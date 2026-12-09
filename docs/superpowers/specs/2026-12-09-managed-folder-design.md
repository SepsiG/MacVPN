# Managed folder (enterprise config distribution) – design

Status: draft, 2026-12-09. Decisions by the maintainer: a **managed folder** (not a policy-defined download, not a
command line import); **built on the team catalog's apply machinery**; a **common part plus a per-user sub-folder**.

## 1. Goal and non-goals

An administrator delivers VPN configs to client machines with the tools they already use (Group Policy
Preferences *Files*, Intune, SCCM, Jamf, Munki, Ansible, Puppet, a login script) by copying files into a fixed,
admin-only folder. MacVPN, WinVPN and LinVPN pick them up by themselves, keep them in step with the folder and
remove them when the files go away.

The driving case: **every user has their own client certificate inside their `.ovpn`**, so one shared, signed team
catalog does not fit. The per-user sub-folder carries those; the common part carries configs that are the same for
everyone.

Non-goals (for now):

- downloading configs from a URL or share named by a policy (possible later on the same sync code);
- distributing passwords, OTP secrets or app settings;
- Windows pre-logon VPN (a separate topic, after this one).

## 2. Locations

| OS | Folder |
| --- | --- |
| Windows | `%ProgramData%\WinVPN-Managed\` (normally `C:\ProgramData\WinVPN-Managed\`) |
| macOS | `/Library/Application Support/MacVPN/Managed/` |
| Linux | `/etc/linvpn/managed/` |

- Files directly in the folder: for **every** user of the machine.
- `Managed/<user name>/`: for that user only. The user name is the login name: Windows `%USERNAME%` (the
  `sAMAccountName` part, without the domain), macOS and Linux the account's short name. The match is
  case-insensitive on Windows and macOS, exact on Linux.
- Only regular files with a config extension (`.ovpn`, `.conf`, `.sstp`, case-insensitive: the extensions of the
  manual import) are read, and the importer then detects the kind (OpenVPN, WireGuard, strongSwan, SSTP). **Other
  files** (`ca.crt`, keys, `auth.txt`, notes) are ignored silently: never opened, never reported. Hidden files
  (`.` prefix), links and deeper sub-folders are ignored too. A config's connection is kept (not removed) when
  its file, or its user folder, exists but cannot be used (untrusted, unreadable, too large, not UTF-8).
- Files a config references (`ca ca.crt`) are inlined from **the same folder** as the config, exactly as on a
  manual import. Credential files (`auth-user-pass <file>`, `askpass <file>`) are **not** used: the line becomes
  the bare directive and the user is asked at the first connect (a payload never carries a user's secrets).

## 3. Trust

There is no signature: the trust comes from who can write the folder. The app reads a folder or a file only if a
non-admin user cannot have written it.

- **macOS / Linux:** the folder, every parent up to `/`, and each file are owned by root, are no symlinks and are
  **neither group- nor world-writable** (no group exception, so `root:admin 0775` is refused; on Linux the group
  bits also show a POSIX ACL's mask). **macOS:** a component with an extended ACL that has any *allow* entry is
  refused too (`acl_get_link_np`, through the `exacl` crate). A file is opened with `O_NOFOLLOW`; symlinks are
  never followed. A file a config references must pass the same check. The per-user folder is typically `root:<user> 0750`, its
  files `root:<user> 0640`, so other users cannot read the private key.
- **Windows:** `macvpn_winsys::acl_check::is_admin_only_below(root, path)`. From the managed folder (`root`) down to
  the file, the owner is `Administrators`, `SYSTEM` or `TrustedInstaller` and no ACE grants anyone else a write
  right (the rule the service applies to `openvpn.exe`). Above `root` only the rights that could replace or rename
  `root` are refused (`DELETE`, delete child, `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_WRITE`, `GENERIC_ALL`): the
  default `ProgramData` ACL lets `Users` add files and folders (`(CI)(WD,AD,...)` without the inherit-only flag),
  which the strict rule would always refuse. Reparse points are refused everywhere. The default `ProgramData` ACL
  lets `Users` create sub-folders, so the **WinVPN Service** (SYSTEM)
  creates `WinVPN-Managed` at start with a protected ACL (SYSTEM and Administrators full control, Users read) and
  leaves an existing one alone if it is in order (as it does for `C:\ProgramData\WinVPN`, which is admin-only and
  therefore cannot hold it: a user could not read its ACL). The MSI does not create it (Windows Installer would
  follow a planted junction). The docs give the `icacls` line that makes a per-user folder `<user>: read` only.
- **Unreadable folders (`FolderState::Unreadable`):** when the managed folder or the user's own sub-folder cannot
  be listed (or an entry of the listing fails), or a symlink or junction is named like the user, nothing changes:
  the problem names the folder, and the next file-system event retries. The cost is that changes to the common
  files are frozen for that user until the folder is readable again, because the names inside the user's folder
  are unknown and their connections must not be removed.
- A folder that fails the check is skipped as a whole and reported (section 6); nothing from it is imported. The
  connections it brought in before stay until the folder is trusted again or removed, so a mistaken ACL change does
  not cut a user off.

## 4. How it works

- **Sync = build a local catalog and apply it.** Each sync reads the trusted files, runs each through
  `importer::prepare` (with the import fixes, e.g. `management*` lines are commented out) and builds a
  `CatalogPayload`:
  - one connection per file, name = the file name without extension, colour none, OTP off, DNS default;
  - the item id is the first 16 bytes of `SHA-256("macvpn-managed-item-v1\n" ‖ scope ‖ "\n" ‖ file name)`, scope
    `common` or `user`, the file name lower-cased on Windows/macOS, so a file keeps its connection (pins, ranking,
    stored password) across changes;
  - a common file and a per-user file are two different items; two configs never share a name in one scope.
- The payload goes to the existing planner and executor (`plan_apply`, `vault/catalog_apply.rs`) under one fixed,
  per-machine catalog id (`managed`), with the root folder **"Managed"** (stored under that name; the UI shows its
  localized label for the managed root). So the behaviour is the team catalog's:
  - read-only config, name and folder; the user can pin, rank, override the colour, connect, and use
    "Duplicate as personal connection";
  - one transaction per sync: add, change, remove;
  - a connection that is up when its file changes or disappears keeps running until it disconnects;
  - risky directives are acknowledged again when the config changes (as for catalogs).
- **Secrets:** the user name, password and private key password are asked at the first connect and stored in the
  user's own vault (as for any connection). A credentials file next to the config is read on import as on a manual
  import.
- **Vault:** no schema change. The managed subscription is an ordinary `catalog_subscriptions` row under a
  fixed, well-known catalog id, with a `file` source naming the managed folder, an all-zero team key and an
  all-zero pinned fingerprint (never used: nothing is fetched or opened for it). The app recognises it by the id
  and never refreshes, lists or unsubscribes it as a team catalog. **No managed connection means no managed
  subscription and no "Managed" folder:** an empty folder (WinVPN's service creates it on every machine) creates
  nothing, and the subscription with its root folder is dropped once its last connection is gone (a connection
  that is up keeps it until it disconnects). An older app (2.1.16) that opens the vault lists it as a team catalog
  named "Managed", shows one failure notice (the folder cannot be fetched) and lets the user unsubscribe it there,
  which removes the managed connections; the new app creates them again at its next sync. This only affects users
  who really have managed files.
- **Backup and restore:** the managed subscription is backed up and restored like a team catalog subscription
  (a restore preview does not count it as lost: the next sync brings it back). Every restore triggers a managed
  sync, which makes it match the folder of this machine (an absent or empty folder removes the connections, the
  subscription and the "Managed" folder).
- **When it runs:**
  - once after the app starts and the vault is unlocked (a locked vault waits, as catalog refreshes do);
  - on file system events of the folder and the user's sub-folder (FSEvents / `ReadDirectoryChangesW` /
    inotify), debounced by 2 s so a GPO or Intune copy of several files is one sync;
  - no polling, and nothing above the managed folder is ever watched. If the folder does not exist, nothing is
    watched; the syncs at launch, wake from sleep and vault unlock pick it up once it appears. Inside the folder,
    a missing user sub-folder is announced by the folder's own event and then watched itself. If the folder is
    deleted while watched, that sync runs once and the watch stops (its parent is not watched).

## 5. Edge cases

- **A file that fails to import** (forbidden directive, unreadable reference, unknown kind): that file is skipped
  and reported; the rest are applied. Its connection, if it had one, stays as it was (a broken copy does not delete
  a working connection).
- **A folder that cannot be listed, or a link named like the user:** nothing changes (see section 3,
  unreadable folders); it is retried on the next file-system event.
- **An empty or deleted folder:** all managed connections are removed (after they disconnect). This is the admin's
  way to take them back.
- **The same config by hand and managed:** they are independent connections; nothing is merged.
- **Multi-user machine:** each user's app sees the common part and its own sub-folder only, and only its own vault
  changes.

## 6. UI

- The **"Managed"** root folder in the connection list, with a badge like the team catalog's.
- In Settings, a **Managed configs** section: the folder path, the last sync time, and a list of problems
  ("`<file>`: forbidden directive …", "folder is writable by non-administrators: ignored"). No buttons except
  "Sync now". All texts in English and Hungarian.
- The connection detail shows "Managed by your organisation" instead of the edit controls.

## 7. Security notes

- The folder check runs on every sync. Unix: the path is checked, then the file is opened with `O_NOFOLLOW` and the
  open descriptor is checked again (`fstat`: owner root, no group or world write), so the read uses the checked
  file. Windows: the check opens its own handle; a swap between the check and the read is not excluded by the code,
  but every folder on the way is admin-only, so only an administrator could do it.
- Nothing new runs as root/SYSTEM: the app (user) reads the folder; the root layer and the Windows service still
  validate every config before OpenVPN starts, as today.
- File names and contents are never logged; problems name the file only.

## 8. Testing

- core: payload building from a folder (ids stable, names, kinds, failing files skipped, per-user scope);
  the trust check with fixture ownership/permissions (Unix in CI with a fake metadata provider, Windows with real
  ACLs in the Windows CI job).
- app-core: a sync applies, updates and removes through the vault; a running connection's removal is deferred;
  a locked vault waits; debounce merges a burst of events.
- Platform: the watcher fires on create/modify/delete; on the Windows VM and the Linux VM end to end with an
  admin-made folder (manual checklist items for the admin-only parts).
- Docs: an admin guide section (GPO Files preference, Intune script, Jamf/Munki, Ansible examples) in English and
  Hungarian, in the three user guides.

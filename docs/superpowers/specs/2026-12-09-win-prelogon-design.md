# WinVPN pre-logon VPN: design

Status: approved design (2026-12-09). The spike (section 9) confirmed feasibility on 2026-12-09.

## 1. Goal

On the Windows sign-in screen, a user picks a VPN connection, types the VPN credentials (including an MFA/OTP code
when the server asks for one), connects, and then signs in to Windows over the live tunnel. This is what the
OpenVPN GUI's pre-logon mode offers today: profiles that carry `management` lines are made for it. After the Windows
sign-in the connection stays up and the user's WinVPN app takes it over.

Use cases: domain sign-in that needs a domain controller, first sign-in on a new laptop, sign-in scripts and Group
Policy that need the company network.

### Decisions (user, 2026-12-09)

| Topic | Decision |
| --- | --- |
| Purpose | A sign-in screen connection the user starts, not an unattended machine tunnel |
| Config source | A separate pre-logon folder, `C:\ProgramData\WinVPN-Managed\prelogon\` |
| After the Windows sign-in | It stays up; the signed-in user's app sees it and can disconnect it |
| Credentials | User name and password, plus an MFA/OTP code when the server asks |
| Approach | WinVPN's own PLAP credential provider (Rust) talking to the WinVPN Service |

### Out of scope

- An unattended machine tunnel (no user interaction).
- WireGuard and native (RAS) connections on the sign-in screen.
- macOS and Linux equivalents.
- Storing any pre-logon credential.

## 2. Background

- The WinVPN Service (`WinVPNService.exe`, LocalSystem) runs every OpenVPN and WireGuard connection. It is reached
  over `\\.\pipe\WinVPN`. A connection belongs to the SID that brought it up. A logoff takes down the connections of
  a SID with no session left. See docs/architecture.md, "The WinVPN Service".
- Before the Windows sign-in there is no user, so there is no unlocked vault. A pre-logon connection cannot come from
  the vault.
- The managed folder (`C:\ProgramData\WinVPN-Managed\`) is created by the service. Only administrators can write to
  it, and its trust rule, scan and import preparation already exist (crates/core/src/managed, fsx).
- Windows shows the "Network sign-in" button on the sign-in screen when a PLAP (Pre-Logon Access Provider) is
  registered. A PLAP is a COM credential provider. LogonUI.exe loads it as SYSTEM in the `CPUS_PLAP` usage scenario,
  and it implements `ICredentialProvider`, `ICredentialProviderCredential` and
  `IConnectableCredentialProviderCredential` (`Connect` and `Disconnect`).
- Windows offers the "Network sign-in" button only while no user session exists: after a restart, or once every user
  has signed out. It is not offered on the lock screen or at a user switch (seen in the spike). The docs say so.

## 3. Components

### 3.1 The credential provider DLL (`crates/plap`, `WinVPNPLAP.dll`, Windows only)

The DLL is a thin client:
- It never reads or parses a config. It asks the service for everything.
- It shows one tile per pre-logon config, with the fields the service says the config needs: user name, password,
  private key passphrase, and the MFA/OTP code when the server asks for one.
- It sends the values to the service and shows the progress and the outcome.
- Its texts follow the Windows display language: English by default, Hungarian when the display language is
  Hungarian. They come from the shared l10n strings.

The DLL must never stop anyone from signing in:
- Every COM entry point is wrapped in `catch_unwind`. A panic becomes an `E_FAIL` result; it never unwinds across the
  FFI boundary.
- LogonUI calls every method, `Connect` included, on its UI thread (seen in the spike). Only `Connect` waits, as
  PLAP expects: pipe I/O runs on a worker thread with timeouts. While it waits, `Connect` reports progress through
  `IQueryContinueWithStatus::SetStatusMessage` and stops when `QueryContinue` says the user cancelled. Every other
  method returns at once.
- If the service cannot be reached, the tile shows a reason, and the other sign-in options keep working.

Built with `windows-rs` (`#[implement]`). The plan confirms the crate choice: version, licence, `unsafe` surface.

### 3.2 Service: the pre-logon requests

New requests on the existing protocol. `SERVICE_VERSION` is bumped. Each request is accepted only from a SYSTEM
caller (LogonUI); any other caller gets the usage error. The caller's SID comes from the pipe's
identification-level impersonation, as for every other request.

| Request | Effect |
| --- | --- |
| `prelogon-list` | The trusted configs: display name, a stable file id, and the fields each one needs |
| `prelogon-up <file-id>` | Starts that config, with the framed secrets in the body |
| `prelogon-status` | State: connecting, needs-response (with the challenge text), connected, or failed (with the reason) |
| `prelogon-respond` | Sends the MFA/OTP answer |
| `prelogon-down` | Cancels or disconnects |

**The pre-logon folder** is `C:\ProgramData\WinVPN-Managed\prelogon\`.
- The service creates it with an admin-only ACL: SYSTEM and Administrators only, no read for Users.
- An existing folder must pass the managed trust rule, with the stricter admin-only ACL. Otherwise it is ignored and
  logged, never repaired. The log names the object that fails and why: its untrusted owner (SID), the first ACE that
  grants another SID a refused right (SID, rights, explicit or inherited), or a reparse point.
- Each file must be owned by SYSTEM or Administrators, changeable and readable only by them. The one repair (decided
  after the first real-hardware test): a file whose only fault is its owner (an administrator's `Copy-Item` or remote
  session makes the administrator's own SID the owner) gets `BUILTIN\Administrators` as its owner, through the handle
  that was checked (opened without following reparse points; refused for folders, reparse points and files with
  several names). Its DACL is never changed; it is checked again before use and logged
  (`pre-logon: <file>: owner set to Administrators (was <SID>)`). This happens only while the folder is listed (the
  sign-in screen asks, or a config is started), never in the background. Other skipped files are logged with the
  concrete reason.
- Its files go through the same scan and import preparation as the managed folder: extensions ovpn and conf, 1 MB
  cap, referenced files trust-checked, `management` lines commented out, credential-file lines stripped. Only
  OpenVPN configs are listed.
- `prelogon` becomes a reserved name: the managed scan never treats it as a user's folder.

**Running the connection:**
- The existing OpenVPN engine runs it: driver choice, management bridge, DNS handling and logs are unchanged.
- At most one pre-logon connection exists at a time.
- Its owner is a reserved pre-logon owner, not a user SID.
- Secrets are zeroized after use and never stored.

### 3.3 Handover at the Windows sign-in

- The service already receives session change events. On `WTS_SESSION_LOGON` for the console session (the session
  where LogonUI ran), the pre-logon connection's owner becomes that session's user SID.
- From then on the connection behaves like any of the user's connections: the user sees it in `status`, can take it
  down, and loses it at logoff.
- With no sign-in, the connection stays up until it is taken down or the machine shuts down.

### 3.4 The app

- `status` marks a pre-logon connection. The app shows it as its own row in the connection list, labelled
  "Pre-logon" ("Bejelentkezés előtti").
- The row is not in the vault and cannot be edited.
- The row shows state, traffic and log, and has a Disconnect button.

### 3.5 Installation

- The MSI has a feature `PreLogon`, off by default. It installs the DLL and registers it: the COM class under HKLM,
  plus `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\PLAP Providers\{CLSID}`. Uninstalling removes
  both.
- Admins enable it with `msiexec /i WinVPN.msi ADDLOCAL=ALL`, through GPO or Intune.
- Tiles appear only while the pre-logon folder has at least one trusted config.

## 4. Data flow

1. The user clicks "Network sign-in" on the sign-in screen, and LogonUI loads the DLL.
2. The DLL sends `prelogon-list`, and the service returns the trusted configs and their fields.
3. The DLL shows one tile per config.
4. The user picks a tile, fills in the fields, and clicks Connect.
5. Inside `Connect`, the DLL sends `prelogon-up` with the framed secrets. It then sends `prelogon-status` every
   500 ms and checks `QueryContinue` for a cancel. This is the only polling in the design, and it lasts only while
   `Connect` runs.
6. If the state is needs-response, the DLL asks for the code and sends `prelogon-respond`.
7. When the state is connected, `Connect` returns success. Windows goes back to its sign-in tiles, and the tunnel is
   up.
8. At the Windows sign-in the service hands the connection over (3.3). The app finds it in `status`.

## 5. Errors and edge cases

- **The service is not running, or runs degraded:** the tile says "The WinVPN Service is not available" or "The
  pre-logon folder has unsafe permissions". Windows sign-in still works.
- **Untrusted folder or file:** it is not listed, and the reason goes to `service.log`.
- **Wrong password or authentication failure:** the existing localized failure text is shown, and the user can retry.
- **Timeout:** one attempt takes at most 60 s. Cancel takes the attempt down.
- **A pre-logon connection already exists:** the tile says so and offers to disconnect it.
- **Security:**
  - Only SYSTEM can send the pre-logon requests, checked from the pipe identity, never from the request.
  - No user can read the pre-logon folder.
  - Secrets are zeroized.
  - The DLL never asks for or sees the Windows password.

## 6. Testing

- **Pure, on every OS:**
  - building the pre-logon list (trust, scan, fields);
  - parsing the requests and the SYSTEM-only check (with an injected caller);
  - the pre-logon state machine;
  - the handover on a session logon event;
  - the reserved `prelogon` name in the managed scan.
- **The service on the Windows VM**, in `console` mode as the standard test user: the whole flow with the fake
  OpenVPN engine. A test seam allows the SYSTEM check to be passed there.
- **The DLL:**
  - unit tests of the field and tile logic;
  - a small COM test host on the VM that loads the DLL and drives it the way LogonUI does, without admin rights.
- **The real sign-in screen** is a manual checklist item:
  - install with `PreLogon`, connect, MFA, wrong password, Cancel;
  - the handover at sign-in, then logoff;
  - an unsafe folder;
  - uninstall removes the registration.
- **The app:** UI tests for the pre-logon row.
- **CI:** admin tests (registration and the real pipe as SYSTEM) go into the `windows-admin` job.

## 7. Energy

- The DLL lives only while the sign-in screen is shown.
- The service gets no new timer. The 500 ms status polling runs only during a connection attempt on the sign-in
  screen.

## 8. Risks

- **Restrictions on the sign-in screen:** Windows limits processes and networking there. The spike checks what we
  need.
- **Code in LogonUI.exe:** a crash there blocks sign-in. This is mitigated by the thin DLL, `catch_unwind`, no
  blocking on the UI thread, and the feature being off by default.
- **Domain sign-in over the VPN** depends on the company network (domain controller reachable, DNS). Only a real
  trial can confirm it.

## 9. Spike (first step)

A throw-away branch with a minimal Rust PLAP DLL. It registers one "Hello" tile; `Connect` sends `version` to the
service over the pipe and shows the answer.

Questions it answers:
1. Does LogonUI load a Rust `windows-rs` credential provider in `CPUS_PLAP`?
2. Can it reach `\\.\pipe\WinVPN` as SYSTEM?
3. Do field updates and `Connect` work from a worker thread?

The maintainer registers the DLL on the VM as admin and checks the sign-in screen at the console. If the spike fails,
we stop and reconsider the approach.

**Result (2026-12-09, Windows 11 VM, branch `spike/plap`):** all three questions are answered yes.
- LogonUI.exe (session 1, SYSTEM `S-1-5-18`) loaded the `windows` 0.62.2 DLL in `CPUS_PLAP` and showed the tile
  after a restart. It did not show on the lock screen or at a user switch.
- `Connect` reached `\\.\pipe\WinVPN` as SYSTEM: `version` answered in 1–6 ms.
- `SetFieldString` and `SetStatusMessage` from `Connect` updated the tile. All calls came on LogonUI's UI thread.

Consequences for the design:
- Every pre-logon request arrives as `S-1-5-18`. The service must not count it as a user: the pre-logon owner and its
  in-flight limit are separate from the SIDs' (3.2).
- The VM's installed service was older (it answered protocol version 1), so the VM gets a current WinVPN before the
  service tests.

## 10. Order of work

1. The spike.
2. The implementation plan.
3. The tasks:
   - service: folder, requests, handover;
   - the DLL;
   - the app row;
   - MSI;
   - docs (admin guide EN and HU, checklist);
   - full verification, crit, merge.

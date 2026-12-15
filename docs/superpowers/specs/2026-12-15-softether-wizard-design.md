# SoftEther wizard (OpenVPN-based) – design

Date: 2026-12-15. Status: approved by the maintainer (approach and design), spec under review.

## Goal

Let a user connect to a **SoftEther VPN Server** with only what a SoftEther administrator usually hands out: host name, port, virtual hub (HUB), user name and password. MacVPN, WinVPN and LinVPN get a **New → SoftEther…** wizard that creates an ordinary **OpenVPN connection** for the server's OpenVPN-compatible listener.

## Background (measured on a real server, 2026-12-15)

- A SoftEther server accepts OpenVPN over TCP on its normal listener port (5555 by default; also 443/992/1194 when open), next to its own protocol. It answered an OpenVPN `P_CONTROL_HARD_RESET_CLIENT_V2` with `HARD_RESET_SERVER_V2`. It also answered SSTP on the same port. UDP 1194 and IKE (UDP 500) did not answer.
- It presents a self-signed certificate whose CN is the host name.
- The existing OpenVPN path connected with this hand-written config (macOS, OpenVPN 2.7.10): `client`, `dev tun`, `proto tcp-client`, `remote <host> <port>`, `nobind`, `auth-user-pass`, `verify-x509-name <host> name`, `data-ciphers AES-256-GCM:AES-128-GCM:AES-256-CBC:AES-128-CBC`, `data-ciphers-fallback AES-128-CBC`, `auth SHA1`, and the server certificate as the inline `<ca>`. User name `<user>@<HUB>`. The server pushed `redirect-gateway def1`, a DNS server, and chose AES-128-CBC/SHA1 (an older SoftEther without cipher negotiation).
- The system curl prints the peer certificate chain with `-w '%{certs}'` on all three platforms (macOS curl 8.7.1 SecureTransport, Windows curl.exe 8.23.0 Schannel, Ubuntu curl 8.18.0 OpenSSL); the fingerprint matched `openssl s_client`.

## Decisions (maintainer)

1. **OpenVPN under the hood**, not the native SoftEther protocol (that would be a separate, much larger project, only if a server without OpenVPN turns up).
2. **The wizard creates an ordinary OpenVPN connection.** No new `VPNKind`, no vault, export, backup, catalog or control-API format change. Older versions, team catalogs, backups and LinVPN (NetworkManager) handle the result as any OpenVPN connection.
3. **Trust on first use with an explicit fingerprint approval**: the wizard fetches the server certificate and the user approves its SHA-256 fingerprint before anything is saved.
4. **Certificate fetching through the existing curl runner** (`crates/platform-api/src/curl`), no new TLS crate.

## User flow

1. Manage window → **New** menu → **SoftEther…** (all three apps; listed after the kinds).
2. **Step 1 – form**: Name (empty → defaults to the host), Host, Port (default 5555), HUB, User name, Password. Validation before the next step:
   - Host: a DNS name or an IPv4/IPv6 literal, no scheme, path or spaces (spaces at the ends are dropped). A name made only of decimal or `0x` hex labels that is not a dotted IPv4 literal (`127.1`, `0x7f.0.0.1`) is refused: resolvers read it as an address.
   - Port: 1–65535.
   - HUB: non-empty, no `@`, no whitespace, at most 255 characters (SoftEther's own limit is lower; we only reject what would break the user name).
   - User name: non-empty, no `@` (the wizard adds `@HUB`), no whitespace at the ends, no control character; `user@HUB` at most 255 bytes (one OpenVPN management value, `management::MAX_VALUE_BYTES`).
   - Password: may be empty (the connection then asks at connect time, as any OpenVPN connection without a stored password); at most 255 bytes and no control character (the management interface's rules), so the saved connection can always send it.
3. **Next** fetches the certificate (busy state; Cancel possible). Errors are shown in the form, in plain words: host not found, no answer / connection refused on that port, not a TLS server, timed out.
4. **Step 2 – approval**: subject, issuer, valid from/to, SHA-256 fingerprint (upper-case colon hex, as `x509.rs` formats it), and warnings:
   - "Self-signed: only you can check that this is the right server. Compare the fingerprint with the server's administrator." (shown for self-signed certificates – the normal SoftEther case);
   - "The certificate is not issued to <host>." when neither the CN nor a SAN DNS name matches the host;
   - "The certificate has expired." / "…is not valid yet." (shown, not blocking; OpenVPN will refuse an expired one anyway).
   Buttons: **Back**, **Trust and Create**.
5. **Trust and Create** saves the OpenVPN connection (config + user name + password in the vault, as today), selects it and opens it in the editor. The wizard closes.

The approval view reuses the look of the existing CA confirmation (`TrustCa.svelte`, `CaConfirmView`), but is its own component (that one is Windows-only and about a CA the app already has).

## Generated configuration

Built by a pure function in `crates/core` from the validated input and the approved certificate chain:

```
# SoftEther: <host>:<port> HUB <hub>
client
dev tun
proto tcp-client
remote <host> <port>
nobind
auth-user-pass
verify-x509-name <host> name          # only when the leaf CN equals the host
data-ciphers AES-256-GCM:AES-128-GCM:AES-256-CBC:AES-128-CBC
data-ciphers-fallback AES-128-CBC
auth SHA1
<ca>
<PEM>
</ca>
```

- `<ca>`: the leaf itself when it is self-signed (issuer equals subject; no signature check is needed here because the user approves the exact fingerprint); otherwise the **last** certificate of the chain curl reported (the top the server sent). If the chain has a single non-self-signed certificate, the wizard says the server did not send its CA and cannot be set up automatically (edge case; the user can still write an OpenVPN config by hand).
- `verify-x509-name … name` only when the leaf's CN equals the host (case-insensitive; the CN's own spelling is written, OpenVPN compares it exactly). With a self-signed leaf whose host is only in the SAN, the `<ca>` pin alone is exact (it is the approved certificate itself). A **CA-issued** leaf must carry the host as its CN: otherwise OpenVPN would accept any certificate that CA signed, even though the user approved one exact leaf fingerprint. Pinning the leaf with `peer-fingerprint` was considered, but LinVPN's NetworkManager plan refuses `peer-fingerprint` (the NM OpenVPN plugin cannot pass it), so such a server is refused before the approval step (defence in depth: the config builder still writes `verify-x509-name` for every CA-issued leaf — its CN, or the host if the CN is missing or not a plain host name, which then never matches and fails closed) ("issued by a CA but does not carry this server name as its common name (CN)…"; the user can still write an OpenVPN config by hand).
- Known limitation, to verify in the manual real-server round: when the server sends its leaf and an intermediate but not the root, the intermediate becomes the `<ca>`, and OpenVPN may fail with "unable to get local issuer certificate".
- `auth SHA1` and the CBC ciphers are for SoftEther servers without cipher negotiation; servers that negotiate pick AES-GCM and ignore `auth`. All directives are already SAFE in the OpenVPN directive policy (`validators/openvpn.rs`), so the generated config passes the existing validation unchanged. Windows note (existing behaviour, docs): a non-AEAD cipher uses TAP-Windows6 instead of DCO.
- No `persist-key` (deprecated in OpenVPN 2.7 – it printed a warning in the test), no `persist-tun` (the app manages reconnects).
- The comment line is informational only; nothing parses it.
- The user name stored in the vault is `<user>@<hub>`.

## Components

| Unit | Responsibility | Depends on |
|---|---|---|
| `crates/core/src/softether.rs` (new) | `SoftEtherInput` + `validate()`, `vpn_user_name(user, hub)`, `openvpn_config(input, &ApprovedChain) -> String`, `ca_choice(chain)`. Pure, no I/O. | `x509.rs` |
| `crates/core/src/x509.rs` | Reused: `parse_der`, `pem_certificates`, `sha256` colon hex, `to_pem`. Add only what is missing (e.g. subject/issuer equality, CN/SAN host match) with tests. | – |
| `crates/platform-api/src/curl/…` | New `peer_certificates(host, port) -> Result<Vec<Certificate PEM>, PeerCertError>`: runs `curl -k -s -o <null> --max-time 15 --proto =https -w '%{certs}' https://<host>:<port>/` through the existing runner, parses the PEM blocks from stdout, maps curl exit codes (6 host not found, 7 refused, 28 timeout, 35 TLS failure …) to `PeerCertError`. `-k` is used only to read the certificate; trust comes from the user's approval. No retries (interactive). | curl runner, core `x509` |
| `crates/app-core` | Two functions behind the Tauri commands: `softether_inspect(input) -> CertApprovalView` (validates, fetches, summarises) and `softether_create(input, approved_sha256) -> ConnectionId`. `create` re-fetches the chain and **refuses if the leaf fingerprint differs** from the approved one (the server changed between the two steps), then builds the config, saves the connection and its secrets with the existing save path, and returns its id. | core, platform-api |
| `app/src-tauri/src/manage.rs` | Thin Tauri commands `softether_inspect`, `softether_create`. | app-core |
| `app/ui/src/lib/manage/SoftEtherWizard.svelte` (new) + `api.ts` | The two-step form; `Sidebar.svelte` gets the **SoftEther…** menu entry. | Tauri commands |
| `crates/core/l10n/strings.json` | New EN/HU strings (labels, errors, warnings, the certificate-changed reason). | – |
| OpenVPN failure reasons (where log lines become a row's reason) | A TLS verify failure (`VERIFY ERROR`, `certificate verify failed`) on a connection whose config starts with the `# SoftEther:` line gets: "The server's certificate changed or is not the approved one. Check with the server's administrator, then create the connection again." Other connections keep today's text. | core |

The macOS root helper (`crates/helper`) is not changed: no root-layer bump.

## Error handling

- Validation errors: per field, before any network access.
- Fetch errors: one line above the buttons, the form keeps its values; **Next** can be pressed again.
- Fingerprint changed between approval and create: the wizard returns to step 2 with the new certificate and a line saying it changed.
- Save errors (vault locked, name clash): existing messages of the create path.
- Nothing is saved before **Trust and Create** succeeds.

## Security notes

- The certificate is fetched without verification (`-k`) on purpose; it is shown to the user and only an approved fingerprint is pinned. The pin is the inline `<ca>`, which OpenVPN enforces on every connect.
- The host comes from the form; it is passed to curl as one argument of a fixed argument list (no shell), and the URL is built from a validated host and port only (IPv6 literals in brackets).
- The password is never logged and never sent anywhere but to the vault; the certificate fetch sends no credentials.
- No new crate; `cargo audit` stays at 0 vulnerabilities.

## Testing

- **Core unit tests (test first):** validation table (good/bad host, port, HUB, user); `vpn_user_name`; `openvpn_config` for a self-signed leaf (with `verify-x509-name`), a CA-issued chain (top of chain as `<ca>`), a self-signed SAN-only leaf (no `verify-x509-name`); the generated config passes `validators::openvpn` unchanged; `ca_choice` edge cases (single non-self-signed cert → error); a CA-issued leaf whose CN is not the host → error.
- **platform-api tests** with the fake command runner: `%{certs}` output parsing (one cert, a chain, garbage), curl exit-code mapping, argument list (no shell, `-k`, `--proto =https`, bracketed IPv6).
- **app-core tests:** `softether_create` refuses a changed fingerprint; creates an OpenVPN connection with user `user@HUB` and the password stored; nothing saved on failure.
- **UI tests (node --test):** the wizard's field validation and step transitions where the existing UI test style allows (source/logic tests as in `menu.test.ts`).
- **l10n check** (`scripts/check-l10n.sh`), fmt, clippy, workspace tests, `check-windows.sh`, notices unchanged.
- **Manual, real server** (address never in the repo): create via the wizard and connect on macOS, Windows (WinVPN Service, TAP-Windows6 because of CBC) and Linux (NetworkManager); wrong password message; changed fingerprint (simulated by editing the `<ca>`) shows the new reason.

## Documentation

User guides (MacVPN, WinVPN, LinVPN; EN + HU) and how-tos (EN + HU): a "SoftEther servers" section – what the wizard needs, the fingerprint check, `user@HUB`, that the server must have its OpenVPN function enabled (the default), and what to do when the certificate changes. Release notes for the version that ships it. `docs/architecture.md`: one paragraph.

## Out of scope

- The native SoftEther protocol, SoftEther `.vpn` account-file import, SSTP or L2TP variants of the wizard, UDP OpenVPN, client-certificate authentication, a "re-fetch certificate" button on existing connections (create the connection again instead).

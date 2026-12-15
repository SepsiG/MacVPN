# SoftEther Wizard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** MacVPN, WinVPN and LinVPN get a **New → SoftEther…** wizard: from host, port, HUB, user name and password it reads the server's certificate, lets the user approve its SHA-256 fingerprint, and saves an ordinary OpenVPN connection (TCP, inline `<ca>` pin, `user@HUB` in the vault) for the SoftEther server's OpenVPN-compatible listener.

**Architecture:** A pure core module (`macvpn_core::softether`) validates the form, picks the CA to pin, builds the OpenVPN config and the approval warnings; `x509` learns the subject CN, the SAN DNS names and "self-issued". The shared curl layer (`macvpn_platform_api::curl::peer`) reads a server's certificate chain with one fixed-argument curl run (`-w %{certs}`), exposed per platform through `Platform::peer_certificate_reader()`. app-core (`softether_wizard` + two `ConnectionsModel` methods) runs inspect/create (create re-reads the chain and refuses a changed fingerprint), saving through the existing store and secret writer. Two thin Tauri commands, a TS validation module mirroring the Rust rules, a Svelte two-step modal and a Sidebar menu entry. A log-classified certificate failure of a `# SoftEther:` config gets its own reason in notifications. No new `VPNKind`, no format change, no new crate, `crates/helper` untouched.

**Tech Stack:** Rust (workspace crates `core`, `platform-api`, `platform-{mac,win,linux}`, `app-core`, `app/src-tauri`), Tauri 2, Svelte 5 + TypeScript (`node --test`), the system curl.

**Spec:** `docs/superpowers/specs/2026-12-15-softether-wizard-design.md` (read it first; it is the source of truth).

**Conventions for every task**
- Test first, see it fail, then implement. Per task run only the touched crate's tests (the named `--test` / `--lib` target); the full suite runs once in Task 12.
- Before each commit: `cargo fmt --all` and `cargo clippy -p <touched crate> --all-targets -- -D warnings` clean.
- Every user-facing string goes through `l10n::tr` (Rust) or the UI's `tr()`, and gets its EN key + Hungarian `hu` in `crates/core/l10n/strings.json` **in the same task** (scope `"app"`, because the UI shows every one of them); then `cargo test -p macvpn-app-core --test l10n_coverage` must pass. Add new entries at the end of the `"strings"` object (after `"The folder cannot be read"`), keeping valid JSON.
- Doc comments (`///`, `//!`) on every public item. No `unwrap()`/`expect()`/`panic!` outside tests. English code and comments.
- Never a real host name or address: `vpn.example.com`, `192.0.2.x`, `2001:db8::/32` only.
- `crates/helper` is not touched (no root bump).
- Energy: the certificate read is one curl run with `--max-time 15`, started only by **Next** / **Trust and Create**; nothing polls; the log-reason refinement reads the stored config only for a certificate failure.
- Commit messages: imperative, scope prefix (`core:`, `platform-api:`, `app-core:`, `app:`, `ui:`, `docs:`), last line `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

---

## File structure

| File | Responsibility |
| --- | --- |
| `crates/core/src/x509.rs` | `Certificate` gains `common_name`, `dns_names`, `self_issued` (parsed from the subject, the subjectAltName extension and the raw issuer/subject names) |
| `crates/core/tests/fixtures/certs/softether-*.pem` (new, 3 files) | Test certificates: self-signed CN=SAN=`vpn.example.com`; self-signed with the host only in the SAN; a leaf + CA chain |
| `crates/core/tests/certificates.rs` | x509 tests for the new fields |
| `crates/core/src/softether.rs` (new) | `SoftEtherInput`, `validate()`, `ValidInput`, `Field`/`FieldError`, `valid_host`, `vpn_user_name`, `url_host`, `host_matches`, `ca_choice`, `ApprovedChain`, `openvpn_config`, `approval_warnings`, `CONFIG_MARKER`, `is_softether_config`. Pure |
| `crates/core/src/lib.rs` | `pub mod softether;` |
| `crates/core/tests/softether.rs` (new) | Validation table, user name, config builder, CA choice, warnings, validator and NM-plan round trips |
| `crates/platform-api/src/curl/peer.rs` (new) | `PeerCertificates` trait, `PeerCertError`, `CurlPeerCertificates` (fixed argv, `%{certs}` parsing, exit-code mapping) |
| `crates/platform-api/src/curl/mod.rs` | `pub mod peer;` |
| `crates/platform-api/src/lib.rs` | `Platform::peer_certificate_reader()` |
| `crates/platform-api/tests/curl_peer.rs` (new) | Fake-runner tests: argv, parsing, exit codes, IPv6 brackets, refused host |
| `crates/platform-mac/src/http.rs`, `src/api/mod.rs` | macOS reader (`/usr/bin/curl`, fixed environment) and the trait method |
| `crates/platform-win/src/win/https.rs`, `src/win/platform.rs` | Windows reader (System32 `curl.exe`) and the trait method |
| `crates/platform-linux/src/lin/curl_runner.rs`, `src/lin/platform.rs` | Linux reader (`/usr/bin/curl`) and the trait method |
| `crates/platform-mac/tests/api.rs` | The macOS reader refuses an invalid host without running curl |
| `crates/app-core/src/softether_wizard.rs` (new) | `CertApprovalView`, `SoftEtherError`, `inspect`, `approval_view`, `same_fingerprint` |
| `crates/app-core/src/lib.rs` | `pub mod softether_wizard;` |
| `crates/app-core/src/connections.rs` | `ConnectionsModel::softether_inspect`, `softether_create` (save path of `create()`/`import_file`) |
| `crates/app-core/tests/softether_wizard.rs` (new) | Inspect/create with a fake reader: validation first, changed fingerprint refused, `user@HUB` + password stored, nothing saved on failure, kind gate, JSON shape |
| `crates/app-core/src/failure_reason.rs` | `FailureKind::ApprovedCertificateChanged`, `classify_with` |
| `crates/app-core/tests/failure_reason_softether.rs` (new) | The SoftEther reason only for `# SoftEther:` configs |
| `app/src-tauri/src/manage.rs`, `src/main.rs`, `build.rs`, `capabilities/manage.json`, `permissions/autogenerated/softether_*.toml` | Commands `softether_inspect`, `softether_create`, registered and granted to the Connections window |
| `app/src-tauri/src/notifications.rs` | `classify` uses `classify_with` (reads the config only for a certificate failure) |
| `app/ui/src/lib/api.ts` | `SoftEtherInput`, `CertApprovalView`, `SoftEtherError` types, `softetherInspect`, `softetherCreate` |
| `app/ui/src/lib/manage/softether.ts` (new) | Form model, field validation mirroring core, backend-error mapping, approval text, menu rule |
| `app/ui/src/lib/manage/softether.test.ts` (new) | `node --test` for the module and the wiring of the Svelte files |
| `app/ui/src/lib/manage/SoftEtherWizard.svelte` (new) | The two-step modal |
| `app/ui/src/lib/manage/Sidebar.svelte`, `Manage.svelte` | The **SoftEther…** menu entry and the wizard's host |
| `crates/core/l10n/strings.json` | New EN/HU texts; `only` dropped from `Subject: %@`, `Valid from %@ to %@`, `SHA-256 fingerprint: %@` |
| `docs/user-guide.{en,hu}.md`, `docs/winvpn-user-guide.{en,hu}.md`, `docs/linvpn-user-guide.{en,hu}.md`, `docs/how-to.{en,hu}.md`, `docs/winvpn-how-to.{en,hu}.md`, `docs/architecture.md`, `docs/manual-test-checklist.md` | "SoftEther servers" sections, architecture paragraph, manual checks |

---

### Task 1: x509 — common name, SAN DNS names, self-issued

**Files:**
- Create: `crates/core/tests/fixtures/certs/softether-self-signed.pem`, `softether-san-only.pem`, `softether-chain.pem`
- Modify: `crates/core/src/x509.rs` (struct `Certificate` ~29-49; `parse_der` ~76-93; `Parsed` ~229-237; `parse` ~240-290; `basic_constraints_ca` ~336-358 replaced by `extensions`)
- Test: `crates/core/tests/certificates.rs`

- [ ] **Step 1: Make the fixtures** (OpenSSL 3+, Homebrew; the keys are thrown away, only certificates go into the repo)

```bash
cd /Users/sepsig/Fejlesztés/macvpn/crates/core/tests/fixtures/certs
OPENSSL="$(brew --prefix openssl)/bin/openssl"
KEYS="$(mktemp -d)"
# Self-signed, CN = SAN = the host (the usual SoftEther certificate).
"$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$KEYS/se.key" -days 7300 \
  -subj "/CN=vpn.example.com" -addext "subjectAltName=DNS:vpn.example.com" -out softether-self-signed.pem
# Self-signed, the host only in the SAN (the CN is something else).
"$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$KEYS/san.key" -days 7300 \
  -subj "/O=Example/CN=SoftEther VPN Server" \
  -addext "subjectAltName=DNS:*.example.com,DNS:vpn.example.com" -out softether-san-only.pem
# A CA and a server certificate it issued; the file is leaf first, then the CA (the order a server sends).
"$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$KEYS/ca.key" -days 7300 \
  -subj "/O=Example/CN=SoftEther Test CA" -addext "basicConstraints=critical,CA:TRUE" -out "$KEYS/ca.pem"
"$OPENSSL" req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$KEYS/leaf.key" \
  -subj "/CN=vpn.example.com" -out "$KEYS/leaf.csr"
printf 'subjectAltName=DNS:vpn.example.com\nbasicConstraints=CA:FALSE\n' > "$KEYS/leaf.ext"
"$OPENSSL" x509 -req -in "$KEYS/leaf.csr" -CA "$KEYS/ca.pem" -CAkey "$KEYS/ca.key" -set_serial 0x5E -days 3650 \
  -extfile "$KEYS/leaf.ext" -out "$KEYS/leaf.pem"
cat "$KEYS/leaf.pem" "$KEYS/ca.pem" > softether-chain.pem
rm -rf "$KEYS"
grep -c 'BEGIN CERTIFICATE' softether-self-signed.pem softether-san-only.pem softether-chain.pem
```

Expected last line output: `softether-self-signed.pem:1`, `softether-san-only.pem:1`, `softether-chain.pem:2`. No `.key` file in the folder (`ls`).

- [ ] **Step 2: Write the failing test** — append to `crates/core/tests/certificates.rs` (after `certificate_counts_and_sizes_are_bounded`, in the `// MARK: - x509` part):

```rust
const SE_SELF_SIGNED: &str = include_str!("fixtures/certs/softether-self-signed.pem");
const SE_SAN_ONLY: &str = include_str!("fixtures/certs/softether-san-only.pem");
const SE_CHAIN: &str = include_str!("fixtures/certs/softether-chain.pem");

#[test]
fn the_common_name_the_san_dns_names_and_self_issued_are_read() {
    let se = &x509::pem_certificates(SE_SELF_SIGNED)[0];
    assert_eq!(se.subject, "CN=vpn.example.com");
    assert_eq!(se.common_name.as_deref(), Some("vpn.example.com"));
    assert_eq!(se.dns_names, ["vpn.example.com"]);
    assert!(se.self_issued);

    let san = &x509::pem_certificates(SE_SAN_ONLY)[0];
    assert_eq!(san.subject, "CN=SoftEther VPN Server, O=Example");
    assert_eq!(san.common_name.as_deref(), Some("SoftEther VPN Server"));
    assert_eq!(san.dns_names, ["*.example.com", "vpn.example.com"]);
    assert!(san.self_issued);

    let chain = x509::pem_certificates(SE_CHAIN);
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].subject, "CN=vpn.example.com");
    assert_eq!(chain[0].issuer, "CN=SoftEther Test CA, O=Example");
    assert_eq!(chain[0].serial, "5E");
    assert!(!chain[0].self_issued);
    assert!(chain[1].self_issued && chain[1].ca);

    // The older fixtures: a CA is self-issued, a client certificate without a SAN has none.
    assert!(x509::pem_certificates(CA)[0].self_issued);
    let client = &x509::pem_certificates(CLIENT_RSA)[0];
    assert!(!client.self_issued);
    assert_eq!(client.common_name.as_deref(), Some("client one"));
    assert!(client.dns_names.is_empty());
}
```

- [ ] **Step 3: Run it** — `cargo test -p macvpn-core --test certificates` → fails to compile: `no field common_name on type &Certificate` (also `dns_names`, `self_issued`).

- [ ] **Step 4: Implement** in `crates/core/src/x509.rs`.

Add to `Certificate` after `pub ca: bool,`:

```rust
    /// The subject's common name: its last `CN` attribute (the most specific one, as OpenVPN's
    /// `verify-x509-name … name` reads it), cleaned like the subject. `None`: the subject has no CN.
    pub common_name: Option<String>,
    /// The subjectAltName extension's DNS names, in order (at most [`MAX_DNS_NAMES`], printable ASCII only; an
    /// unreadable extension gives none).
    pub dns_names: Vec<String>,
    /// The issuer's encoded name equals the subject's: a self-signed certificate (the signature is not checked).
    pub self_issued: bool,
```

Add next to the other limits (after `EXPIRY_WARNING_DAYS`):

```rust
/// At most this many subjectAltName DNS names are kept.
pub const MAX_DNS_NAMES: usize = 64;
```

In `parse_der`, extend the struct literal after `ca: parsed.ca,`:

```rust
        common_name: parsed.common_name,
        dns_names: parsed.dns_names,
        self_issued: parsed.self_issued,
```

Add the constants after `const BASIC_CONSTRAINTS: …;`:

```rust
/// id-ce-subjectAltName (2.5.29.17).
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
/// `dNSName [2] IMPLICIT IA5String` of a `GeneralName`.
const DNS_NAME: u8 = 0x82;
/// id-at-commonName (2.5.4.3).
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// The longest DNS name kept (RFC 1035).
const MAX_DNS_NAME_BYTES: usize = 253;
```

Extend `Parsed` with:

```rust
    common_name: Option<String>,
    dns_names: Vec<String>,
    self_issued: bool,
```

In `parse`, replace the issuer, subject and extension parts:

```rust
    let issuer_der = t.expect(SEQUENCE)?;
    let issuer = name(issuer_der).unwrap_or_else(|| "?".into());
    let mut validity = Der::new(t.expect(SEQUENCE)?);
    let not_before = time(validity.read()?)?;
    let not_after = time(validity.read()?)?;
    if !validity.is_empty() {
        return None;
    }
    let subject_der = t.expect(SEQUENCE)?;
    let subject = name(subject_der)?;
    let common_name = common_name(subject_der);
    let key_type = key_type(t.expect(SEQUENCE)?).unwrap_or_else(|| "?".into());
    let mut ca = false;
    let mut dns_names = Vec::new();
    while !t.is_empty() {
        let (tag, value) = t.read()?;
        if tag == EXTENSIONS_TAG {
            if version != 2 {
                return None;
            }
            let read = extensions(value)?;
            ca = read.ca;
            dns_names = read.dns_names;
        }
    }
```

and the final line:

```rust
    Some(Parsed {
        subject,
        issuer,
        serial,
        not_before,
        not_after,
        key_type,
        ca,
        common_name,
        dns_names,
        self_issued: issuer_der == subject_der,
    })
```

Replace `basic_constraints_ca` with:

```rust
/// What the extensions say: `cA` of basicConstraints (`false` when absent) and the subjectAltName's DNS names.
struct Extensions {
    ca: bool,
    dns_names: Vec<String>,
}

/// The extensions this reader uses. A malformed list or basicConstraints makes the certificate unreadable (as
/// before); a subjectAltName it cannot read only gives no DNS names.
fn extensions(value: &[u8]) -> Option<Extensions> {
    let mut wrapper = Der::new(value);
    let mut list = Der::new(wrapper.expect(SEQUENCE)?);
    let mut out = Extensions { ca: false, dns_names: Vec::new() };
    while !list.is_empty() {
        let mut ext = Der::new(list.expect(SEQUENCE)?);
        let oid = ext.expect(OID)?;
        if ext.peek_tag() == Some(BOOLEAN) {
            ext.expect(BOOLEAN)?; // critical
        }
        let value = ext.expect(OCTET_STRING)?;
        if oid == BASIC_CONSTRAINTS {
            let mut bc = Der::new(value);
            let mut seq = Der::new(bc.expect(SEQUENCE)?);
            if seq.peek_tag() == Some(BOOLEAN) {
                out.ca = seq.expect(BOOLEAN)? == [0xFF];
            }
        } else if oid == SUBJECT_ALT_NAME {
            out.dns_names = dns_names(value).unwrap_or_default();
        }
    }
    Some(out)
}

/// The `dNSName` entries of a `GeneralNames` (printable ASCII, at most [`MAX_DNS_NAMES`]); other name forms are
/// skipped.
fn dns_names(value: &[u8]) -> Option<Vec<String>> {
    let mut outer = Der::new(value);
    let mut names = Der::new(outer.expect(SEQUENCE)?);
    let mut out = Vec::new();
    while !names.is_empty() {
        let (tag, name) = names.read()?;
        let printable = !name.is_empty() && name.len() <= MAX_DNS_NAME_BYTES && name.iter().all(u8::is_ascii_graphic);
        if tag == DNS_NAME && printable && out.len() < MAX_DNS_NAMES {
            out.push(String::from_utf8_lossy(name).into_owned());
        }
    }
    Some(out)
}

/// The last `CN` of a `Name` (DER order runs from the most general part to the most specific), cleaned like the
/// parts of [`name`].
fn common_name(value: &[u8]) -> Option<String> {
    let mut found = None;
    let mut rdns = Der::new(value);
    while !rdns.is_empty() {
        let mut set = Der::new(rdns.expect(SET)?);
        while !set.is_empty() {
            let mut atv = Der::new(set.expect(SEQUENCE)?);
            let oid = atv.expect(OID)?;
            let (tag, text) = atv.read()?;
            if oid == COMMON_NAME {
                found = Some(string_value(tag, text).chars().take(MAX_NAME_CHARACTERS).collect());
            }
        }
    }
    found
}
```

Update the module doc's first sentence to mention "the common name, the subjectAltName DNS names, whether it is self-issued".

- [ ] **Step 5: Run** — `cargo test -p macvpn-core --test certificates` → all pass (the existing tests unchanged). Then `cargo clippy -p macvpn-core --all-targets -- -D warnings`.

- [ ] **Step 6: Commit**

```bash
git add crates/core/src/x509.rs crates/core/tests/certificates.rs crates/core/tests/fixtures/certs/softether-*.pem
git commit -m "core: x509 reads the common name, SAN DNS names and self-issued" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 2: core `softether` — the form and its validation

**Files:**
- Create: `crates/core/src/softether.rs`
- Modify: `crates/core/src/lib.rs` (add `pub mod softether;` between `pub mod service_proto;` and `pub mod status;`), `crates/core/l10n/strings.json`
- Test: `crates/core/tests/softether.rs`

- [ ] **Step 1: Write the failing test** — `crates/core/tests/softether.rs`:

```rust
//! The SoftEther wizard's pure part (spec `2026-12-15-softether-wizard-design.md`): the form's rules, the VPN user
//! name, the generated OpenVPN config, the CA it pins and the approval warnings. The certificates are the
//! `fixtures/certs/softether-*.pem` test certificates (host `vpn.example.com`).

use macvpn_core::l10n::AppLanguage;
use macvpn_core::softether::{
    DEFAULT_PORT, Field, FieldError, SoftEtherInput, url_host, valid_host, valid_hub, valid_user, vpn_user_name,
};

fn english() {
    AppLanguage::set_thread_override(Some(AppLanguage::En));
}

fn input() -> SoftEtherInput {
    SoftEtherInput {
        name: "Office".into(),
        host: "vpn.example.com".into(),
        port: u32::from(DEFAULT_PORT),
        hub: "SALES".into(),
        user: "alice".into(),
        password: "pw".into(),
    }
}

fn fields(result: Result<macvpn_core::softether::ValidInput, Vec<FieldError>>) -> Vec<Field> {
    result.err().unwrap_or_default().into_iter().map(|e| e.field).collect()
}

// MARK: - Validation

#[test]
fn hosts_are_dns_names_or_ip_literals_without_scheme_path_or_spaces() {
    let longest = vec!["a"; 127].join("."); // 253 bytes
    for good in [
        "vpn.example.com",
        "VPN.Example.COM",
        "localhost",
        "a-b.example",
        "xn--bcher-kva.example",
        "192.0.2.10",
        "2001:db8::1",
        "::1",
        longest.as_str(),
    ] {
        assert!(valid_host(good), "{good}");
    }
    let too_long = vec!["a"; 128].join(".");
    let long_label = "a".repeat(64);
    for bad in [
        "",
        "https://vpn.example.com",
        "vpn.example.com/path",
        "vpn example.com",
        " vpn.example.com",
        "vpn.example.com:5555",
        "-vpn.example.com",
        "vpn-.example.com",
        "vpn..example.com",
        "vpn.example.com.",
        "user@vpn.example.com",
        "1.2.3",
        "192.0.2.256",
        "[2001:db8::1]",
        "fe80::1%en0",
        "bücher.example",
        too_long.as_str(),
        long_label.as_str(),
    ] {
        assert!(!valid_host(bad), "{bad}");
    }
}

#[test]
fn a_good_form_is_accepted_and_an_empty_name_becomes_the_host() {
    let ok = input().validate().unwrap();
    assert_eq!((ok.name.as_str(), ok.host.as_str(), ok.port), ("Office", "vpn.example.com", 5555));
    assert_eq!((ok.hub.as_str(), ok.user.as_str(), ok.password.as_str()), ("SALES", "alice", "pw"));
    let unnamed = SoftEtherInput { name: "   ".into(), password: String::new(), ..input() }.validate().unwrap();
    assert_eq!(unnamed.name, "vpn.example.com");
    assert_eq!(unnamed.password, "");
    let trimmed = SoftEtherInput { name: "  Office  ".into(), ..input() }.validate().unwrap();
    assert_eq!(trimmed.name, "Office");
}

#[test]
fn ports_are_1_to_65535() {
    for good in [1, 443, 5555, 65535] {
        assert!(SoftEtherInput { port: good, ..input() }.validate().is_ok(), "{good}");
    }
    for bad in [0, 65536, 70000] {
        assert_eq!(fields(SoftEtherInput { port: bad, ..input() }.validate()), [Field::Port], "{bad}");
    }
}

#[test]
fn the_hub_has_no_at_sign_no_whitespace_and_at_most_255_characters() {
    for good in ["SALES", "hub-1_2", "Értékesítés"] {
        assert!(SoftEtherInput { hub: good.into(), ..input() }.validate().is_ok(), "{good}");
    }
    assert!(valid_hub(&"h".repeat(255)));
    for bad in ["", "SA LES", "SALES@x", "\tSALES", "SALES\u{1}", "h".repeat(256).as_str()] {
        assert_eq!(fields(SoftEtherInput { hub: bad.into(), ..input() }.validate()), [Field::Hub], "{bad:?}");
    }
}

#[test]
fn the_user_name_has_no_at_sign_and_no_spaces_at_its_ends() {
    for good in ["alice", "Alice Smith", "a.b-c"] {
        assert!(SoftEtherInput { user: good.into(), ..input() }.validate().is_ok(), "{good}");
    }
    assert!(valid_user(&"u".repeat(255)));
    for bad in ["", " alice", "alice ", "alice@SALES", "\u{1}alice", "a\u{2028}b", "a\u{85}b", "u".repeat(256).as_str()]
    {
        assert_eq!(fields(SoftEtherInput { user: bad.into(), ..input() }.validate()), [Field::User], "{bad:?}");
    }
}

#[test]
fn every_bad_field_is_reported_in_form_order_with_its_text() {
    english();
    let bad = SoftEtherInput {
        name: "\u{7}".into(),
        host: "https://vpn.example.com".into(),
        port: 0,
        hub: "".into(),
        user: "alice@SALES".into(),
        password: "x".repeat(256),
    };
    let errors = bad.validate().unwrap_err();
    let order: Vec<Field> = errors.iter().map(|e| e.field).collect();
    assert_eq!(order, [Field::Name, Field::Host, Field::Port, Field::Hub, Field::User, Field::Password]);
    assert_eq!(errors[1].message, "Enter the host name or IP address of the server (no https://, path or spaces).");
    assert_eq!(errors[2].message, "The port must be a number from 1 to 65535.");
    assert_eq!(errors[3].message, "Enter the HUB name: no @ and no spaces, at most 255 characters.");
    assert_eq!(errors[4].message, "Enter the user name without @HUB and without spaces at the start or end.");
    assert_eq!(errors[0].message, "The name is too long or contains a control character.");
    assert_eq!(errors[5].message, "The password is too long or contains a control character.");
    assert_eq!(Field::Host.message(), errors[1].message);
}

#[test]
fn the_password_is_never_in_the_debug_text() {
    let form = SoftEtherInput { password: "s3cr3t-pw".into(), ..input() };
    let text = format!("{:?} {:?}", form, form.validate().unwrap());
    assert!(!text.contains("s3cr3t"), "{text}");
    assert!(text.contains("<redacted>"));
}

#[test]
fn the_host_is_trimmed_before_it_is_checked() {
    let ok = SoftEtherInput { host: " vpn.example.com ".into(), name: String::new(), ..input() }.validate().unwrap();
    assert_eq!(ok.host, "vpn.example.com");
    assert_eq!(ok.name, "vpn.example.com");
}

#[test]
fn a_name_of_only_decimal_or_hex_numbers_is_refused_because_resolvers_read_it_as_an_address() {
    for bad in ["0x7f.0.0.1", "0x7F000001", "127.1", "0x.0", "0177.0.0.1"] {
        assert!(!valid_host(bad), "{bad}");
    }
    for good in [
        "0xcafe.example.com",
        "vpn.0xc0.example.com",
        "0x.example.com",
        "0xg.example.com",
        "x0.example.com",
        "a0x1.example.com",
    ] {
        assert!(valid_host(good), "{good}");
    }
}

#[test]
fn the_length_limits_are_inclusive() {
    let label63 = format!("{}.example.com", "a".repeat(63));
    let label64 = format!("{}.example.com", "a".repeat(64));
    assert!(valid_host(&label63));
    assert!(!valid_host(&label64));

    let name255 = SoftEtherInput { name: "n".repeat(255), ..input() }.validate().unwrap();
    assert_eq!(name255.name.chars().count(), 255);
    assert_eq!(fields(SoftEtherInput { name: "n".repeat(256), ..input() }.validate()), [Field::Name]);

    assert!(SoftEtherInput { password: "p".repeat(255), ..input() }.validate().is_ok());
    assert_eq!(fields(SoftEtherInput { password: "p".repeat(256), ..input() }.validate()), [Field::Password]);
}

#[test]
fn the_password_follows_the_openvpn_management_rules() {
    english();
    for bad in ["pass\nword", "pass\rword", "\u{0}", "tab\tpw", "pw\u{7f}", "pw\u{85}", "pw\u{2028}"] {
        let errors = SoftEtherInput { password: bad.into(), ..input() }.validate().unwrap_err();
        assert_eq!(errors.iter().map(|e| e.field).collect::<Vec<_>>(), [Field::Password], "{bad:?}");
        assert_eq!(errors[0].message, "The password is too long or contains a control character.");
    }
    // Counted in UTF-8 bytes: 255 fit, 256 do not.
    let accented = format!("{}a", "é".repeat(127));
    assert_eq!(accented.len(), 255);
    assert!(SoftEtherInput { password: accented.clone(), ..input() }.validate().is_ok());
    assert_eq!(fields(SoftEtherInput { password: format!("{accented}a"), ..input() }.validate()), [Field::Password]);
}

#[test]
fn user_at_hub_fits_in_one_management_value() {
    english();
    // 127 + "@" + 127 = 255 bytes.
    let fits = SoftEtherInput { user: "u".repeat(127), hub: "h".repeat(127), ..input() };
    assert_eq!(vpn_user_name(&fits.user, &fits.hub).len(), 255);
    assert!(fits.validate().is_ok());
    let too_long = SoftEtherInput { user: "u".repeat(128), hub: "h".repeat(127), ..input() };
    let errors = too_long.validate().unwrap_err();
    assert_eq!(errors.iter().map(|e| e.field).collect::<Vec<_>>(), [Field::User]);
    assert_eq!(
        errors[0].message,
        "The user name and the HUB name together are too long (user@HUB: at most 255 bytes)."
    );
    // Counted in bytes: 85 three-byte characters + "@SALES" are 261 bytes but only 91 characters.
    let wide = SoftEtherInput { user: "€".repeat(85), ..input() };
    assert_eq!(fields(wide.validate()), [Field::User]);
    // A bad HUB is reported on the HUB only, not again on the user.
    let bad_hub = SoftEtherInput { user: "u".repeat(200), hub: "h a".repeat(30), ..input() };
    assert_eq!(fields(bad_hub.validate()), [Field::Hub]);
}

#[test]
fn the_vpn_user_name_and_the_url_host() {
    assert_eq!(vpn_user_name("alice", "SALES"), "alice@SALES");
    assert_eq!(url_host("vpn.example.com"), "vpn.example.com");
    assert_eq!(url_host("192.0.2.10"), "192.0.2.10");
    assert_eq!(url_host("2001:db8::1"), "[2001:db8::1]");
}

#[test]
fn the_form_arrives_as_camel_case_json_and_unknown_fields_are_refused() {
    let json = r#"{"name":"","host":"vpn.example.com","port":5555,"hub":"SALES","user":"alice","password":""}"#;
    let parsed: SoftEtherInput = serde_json::from_str(json).unwrap();
    assert_eq!(parsed.port, 5555);
    let extra = r#"{"name":"","host":"h","port":1,"hub":"H","user":"u","password":"","x":1}"#;
    assert!(serde_json::from_str::<SoftEtherInput>(extra).is_err());
}
```

- [ ] **Step 2: Run it** — `cargo test -p macvpn-core --test softether` → fails to compile (`unresolved import macvpn_core::softether`).

- [ ] **Step 3: Implement** — `crates/core/src/softether.rs`:

```rust
//! The SoftEther wizard (spec `docs/superpowers/specs/2026-12-15-softether-wizard-design.md`): what a SoftEther
//! administrator hands out (host, port, virtual hub, user name, password) and the server certificate the user
//! approved become an ordinary OpenVPN connection for the server's OpenVPN-compatible TCP listener. Pure: no I/O,
//! no clock (the caller passes the time).
//!
//! ```
//! use macvpn_core::softether::{url_host, vpn_user_name};
//! assert_eq!(vpn_user_name("alice", "SALES"), "alice@SALES");
//! assert_eq!(url_host("2001:db8::1"), "[2001:db8::1]");
//! ```

use crate::l10n;
use crate::management::MAX_VALUE_BYTES;
use crate::mfa;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// SoftEther's default listener port.
pub const DEFAULT_PORT: u16 = 5555;
/// The longest connection name, HUB name and user name accepted, in characters.
pub const MAX_TEXT_CHARS: usize = 255;
/// The longest host name (RFC 1035).
const MAX_HOST_BYTES: usize = 253;
/// The longest DNS label.
const MAX_LABEL_BYTES: usize = 63;

/// The wizard's form as the UI sends it (JSON, camelCase; an unknown field is refused).
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SoftEtherInput {
    /// The connection's name; empty: the host.
    pub name: String,
    /// A DNS name or an IPv4 / IPv6 literal (no brackets); spaces at its ends are dropped.
    pub host: String,
    /// 1–65535 (wider here so an out-of-range number reaches [`SoftEtherInput::validate`]).
    pub port: u32,
    /// The virtual hub.
    pub hub: String,
    /// The user name without `@HUB`.
    pub user: String,
    /// May be empty: the connection then asks when connecting.
    pub password: String,
}

impl fmt::Debug for SoftEtherInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftEtherInput")
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("hub", &self.hub)
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// A form that passed [`SoftEtherInput::validate`]. Build it only through `validate()`: its fields go into an
/// OpenVPN config, so they must not contain newlines or control characters.
#[derive(Clone, PartialEq, Eq)]
pub struct ValidInput {
    /// The trimmed name, or the host when it was empty.
    pub name: String,
    /// The checked host (DNS name or IP literal, no brackets).
    pub host: String,
    /// The checked port, 1–65535.
    pub port: u16,
    /// The checked virtual hub.
    pub hub: String,
    /// The checked user name without `@HUB`.
    pub user: String,
    /// The password; may be empty.
    pub password: String,
}

impl fmt::Debug for ValidInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidInput")
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("hub", &self.hub)
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// A field of the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Field {
    /// The connection's name.
    Name,
    /// The server's host.
    Host,
    /// The server's port.
    Port,
    /// The virtual hub.
    Hub,
    /// The user name.
    User,
    /// The password.
    Password,
}

impl Field {
    /// What the field needs, in plain words (a literal key per arm).
    pub fn message(self) -> String {
        match self {
            Field::Name => l10n::tr("The name is too long or contains a control character.", &[]),
            Field::Host => {
                l10n::tr("Enter the host name or IP address of the server (no https://, path or spaces).", &[])
            }
            Field::Port => l10n::tr("The port must be a number from 1 to 65535.", &[]),
            Field::Hub => l10n::tr("Enter the HUB name: no @ and no spaces, at most 255 characters.", &[]),
            Field::User => l10n::tr("Enter the user name without @HUB and without spaces at the start or end.", &[]),
            Field::Password => l10n::tr("The password is too long or contains a control character.", &[]),
        }
    }
}

/// A field that is not right and why (shown under the field).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FieldError {
    /// The field that is not right.
    pub field: Field,
    /// What the field needs, translated.
    pub message: String,
}

impl FieldError {
    fn of(field: Field) -> FieldError {
        FieldError { field, message: field.message() }
    }

    /// `user@HUB` would not fit in one OpenVPN management value (shown under the user name).
    fn user_at_hub_too_long() -> FieldError {
        FieldError {
            field: Field::User,
            message: l10n::tr(
                "The user name and the HUB name together are too long (user@HUB: at most 255 bytes).",
                &[],
            ),
        }
    }
}

impl SoftEtherInput {
    /// The checked form, or every field that is not right, in form order. Runs before any network access.
    pub fn validate(&self) -> Result<ValidInput, Vec<FieldError>> {
        let mut errors = Vec::new();
        let name = self.name.trim();
        if too_long(name) || has_control(name) {
            errors.push(FieldError::of(Field::Name));
        }
        let host = self.host.trim();
        if !valid_host(host) {
            errors.push(FieldError::of(Field::Host));
        }
        let port = u16::try_from(self.port).ok().filter(|p| *p != 0);
        if port.is_none() {
            errors.push(FieldError::of(Field::Port));
        }
        let hub_ok = valid_hub(&self.hub);
        if !hub_ok {
            errors.push(FieldError::of(Field::Hub));
        }
        if !valid_user(&self.user) {
            errors.push(FieldError::of(Field::User));
        } else if hub_ok && vpn_user_name(&self.user, &self.hub).len() > MAX_VALUE_BYTES {
            errors.push(FieldError::user_at_hub_too_long());
        }
        if !valid_password(&self.password) {
            errors.push(FieldError::of(Field::Password));
        }
        match port {
            Some(port) if errors.is_empty() => Ok(ValidInput {
                name: if name.is_empty() { host } else { name }.to_string(),
                host: host.to_string(),
                port,
                hub: self.hub.clone(),
                user: self.user.clone(),
                password: self.password.clone(),
            }),
            _ => Err(errors),
        }
    }
}

fn too_long(text: &str) -> bool {
    text.chars().count() > MAX_TEXT_CHARS
}

/// C0 and C1 controls and U+2028 / U+2029: what the management interface refuses (`mfa::has_control`).
fn has_control(text: &str) -> bool {
    mfa::has_control(text)
}

/// A DNS name (ASCII letters, digits and `-` per label, 1–63 bytes, not starting or ending with `-`; at most 253
/// bytes) or an IPv4 / IPv6 literal. No scheme, port, path, brackets, zone or spaces. A name whose every label is
/// a number (decimal, or `0x` and hex digits) but that is not a dotted IPv4 literal is refused: resolvers
/// (`inet_aton`) read it as an address (`127.1`, `0x7f.0.0.1`). An internationalized name must be given in its
/// `xn--` form.
pub fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_HOST_BYTES {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    if host.contains(':') {
        return host.parse::<Ipv6Addr>().is_ok();
    }
    let labels: Vec<&str> = host.split('.').collect();
    let all_numeric = labels.iter().all(|l| is_number(l));
    !all_numeric && labels.iter().all(|l| valid_label(l))
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_BYTES
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// A label `inet_aton` reads as a number: decimal digits, or `0x` / `0X` followed only by hex digits.
fn is_number(label: &str) -> bool {
    let decimal = !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit());
    let hex = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
        .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()));
    decimal || hex
}

/// A HUB name: not empty, no `@`, no whitespace or control character, at most [`MAX_TEXT_CHARS`].
pub fn valid_hub(hub: &str) -> bool {
    !hub.is_empty()
        && !too_long(hub)
        && !hub.contains('@')
        && !hub.chars().any(char::is_whitespace)
        && !has_control(hub)
}

/// A user name: not empty, no `@` (the wizard adds `@HUB`), no whitespace at its ends, no control character, at
/// most [`MAX_TEXT_CHARS`].
pub fn valid_user(user: &str) -> bool {
    !user.is_empty() && !too_long(user) && !user.contains('@') && user.trim() == user && !has_control(user)
}

/// A password OpenVPN's management interface can send: at most [`MAX_VALUE_BYTES`] bytes and no control
/// character (the rules of `management::ManagementCommand::quote`). May be empty.
pub fn valid_password(password: &str) -> bool {
    password.len() <= MAX_VALUE_BYTES && !has_control(password)
}

/// The user name SoftEther expects over OpenVPN: `<user>@<hub>` (stored in the vault).
pub fn vpn_user_name(user: &str, hub: &str) -> String {
    format!("{user}@{hub}")
}

/// The host as it goes into a URL or a `host:port` text: an IPv6 literal in brackets.
pub fn url_host(host: &str) -> String {
    if host.contains(':') { format!("[{host}]") } else { host.to_string() }
}
```

Add to `crates/core/l10n/strings.json` (end of `"strings"`):

```json
    "The name is too long or contains a control character.": {
      "hu": "A név túl hosszú, vagy vezérlőkaraktert tartalmaz.",
      "scope": "app"
    },
    "Enter the host name or IP address of the server (no https://, path or spaces).": {
      "hu": "Add meg a szerver nevét vagy IP-címét (https://, elérési út és szóköz nélkül).",
      "scope": "app"
    },
    "The port must be a number from 1 to 65535.": {
      "hu": "A port 1 és 65535 közötti szám legyen.",
      "scope": "app"
    },
    "Enter the HUB name: no @ and no spaces, at most 255 characters.": {
      "hu": "Add meg a HUB nevét: @ és szóköz nélkül, legfeljebb 255 karakter.",
      "scope": "app"
    },
    "Enter the user name without @HUB and without spaces at the start or end.": {
      "hu": "Add meg a felhasználónevet @HUB nélkül, az elején és a végén szóköz nélkül.",
      "scope": "app"
    },
    "The password is too long or contains a control character.": {
      "hu": "A jelszó túl hosszú, vagy vezérlőkaraktert tartalmaz.",
      "scope": "app"
    },
    "The user name and the HUB name together are too long (user@HUB: at most 255 bytes).": {
      "hu": "A felhasználónév és a HUB neve együtt túl hosszú (felhasználónév@HUB: legfeljebb 255 bájt).",
      "scope": "app"
    }
```

- [ ] **Step 4: Run** — `cargo test -p macvpn-core --test softether` → 14 passed; `cargo test -p macvpn-core --doc softether` → 1 passed; `cargo test -p macvpn-core --test l10n` and `cargo test -p macvpn-app-core --test l10n_coverage` → pass.

- [ ] **Step 5: Commit**

```bash
git add crates/core/src/softether.rs crates/core/src/lib.rs crates/core/tests/softether.rs crates/core/l10n/strings.json
git commit -m "core: SoftEther wizard form and its validation" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 3: core `softether` — CA choice, generated config, warnings

**Files:**
- Modify: `crates/core/src/softether.rs`, `crates/core/l10n/strings.json`
- Test: `crates/core/tests/softether.rs`

- [ ] **Step 1: Write the failing test** — append to `crates/core/tests/softether.rs` (and extend its `use` list as shown):

```rust
use macvpn_core::models::{Connection, VPNKind};
use macvpn_core::nm_plan::{self, Caps, Input, NmValue};
use macvpn_core::softether::{
    ApprovedChain, CONFIG_MARKER, ChainError, approval_warnings, ca_choice, host_matches, is_softether_config,
    openvpn_config,
};
use macvpn_core::validators::OpenVPNValidator;
use macvpn_core::x509::{self, Certificate};
use macvpn_core::TargetOs;
use std::collections::HashSet;
use std::path::Path;

const SELF_SIGNED: &str = include_str!("fixtures/certs/softether-self-signed.pem");
const SAN_ONLY: &str = include_str!("fixtures/certs/softether-san-only.pem");
const CHAIN: &str = include_str!("fixtures/certs/softether-chain.pem");
const DAY: i64 = 86_400;

fn certs(pem: &str) -> Vec<Certificate> {
    x509::pem_certificates(pem)
}

fn config_of(pem: &str) -> String {
    openvpn_config(&input().validate().unwrap(), &ApprovedChain::from_chain(&certs(pem), "vpn.example.com").unwrap())
}

// MARK: - CA choice

#[test]
fn the_pinned_ca_is_a_self_signed_leaf_itself_or_the_top_of_the_chain() {
    let leaf = certs(SELF_SIGNED);
    assert_eq!(ca_choice(&leaf), Ok(&leaf[0]));
    let chain = certs(CHAIN);
    assert_eq!(ca_choice(&chain), Ok(&chain[1]));
    // A self-signed leaf wins even if the server sent more after it.
    let mut padded = certs(SELF_SIGNED);
    padded.extend(certs(CHAIN));
    assert_eq!(ca_choice(&padded).map(|c| c.sha256.clone()), Ok(leaf[0].sha256.clone()));
    // A single certificate that is not self-signed: the server did not send its CA.
    assert_eq!(ca_choice(&chain[..1]), Err(ChainError::MissingCa));
    assert_eq!(ca_choice(&[]), Err(ChainError::NoCertificate));
    let approved = ApprovedChain::from_chain(&chain, "vpn.example.com").unwrap();
    assert_eq!((approved.leaf.sha256.as_str(), approved.ca.sha256.as_str()), (chain[0].sha256.as_str(), chain[1].sha256.as_str()));
    assert_eq!(ApprovedChain::from_chain(&chain[..1], "vpn.example.com"), Err(ChainError::MissingCa));
}

#[test]
fn the_chain_errors_say_what_to_do() {
    english();
    assert_eq!(ChainError::NoCertificate.message(), "The server sent no certificate.");
    assert_eq!(
        ChainError::MissingCa.message(),
        "The server did not send its CA certificate, so the connection cannot be set up automatically. Write an OpenVPN config by hand instead."
    );
}

// MARK: - Generated config

#[test]
fn a_self_signed_server_gets_the_measured_config_with_verify_x509_name() {
    let leaf = &certs(SELF_SIGNED)[0];
    let expected = format!(
        "# SoftEther: vpn.example.com:5555 HUB SALES\n\
         client\n\
         dev tun\n\
         proto tcp-client\n\
         remote vpn.example.com 5555\n\
         nobind\n\
         auth-user-pass\n\
         verify-x509-name vpn.example.com name\n\
         data-ciphers AES-256-GCM:AES-128-GCM:AES-256-CBC:AES-128-CBC\n\
         data-ciphers-fallback AES-128-CBC\n\
         auth SHA1\n\
         <ca>\n\
         {}</ca>\n",
        x509::to_pem(&leaf.der)
    );
    assert_eq!(config_of(SELF_SIGNED), expected);
    assert!(!config_of(SELF_SIGNED).contains("persist-"));
}

#[test]
fn a_ca_issued_chain_pins_the_top_and_a_self_signed_san_only_leaf_has_no_verify_x509_name() {
    let chain = certs(CHAIN);
    let issued = config_of(CHAIN);
    assert!(issued.contains(&format!("<ca>\n{}</ca>\n", x509::to_pem(&chain[1].der))));
    assert!(!issued.contains(&x509::to_pem(&chain[0].der)));
    assert!(issued.contains("verify-x509-name vpn.example.com name\n"));
    // A self-signed leaf, CN "SoftEther VPN Server", the host only in the SAN: the exact <ca> pin alone.
    let san = config_of(SAN_ONLY);
    assert!(!san.contains("verify-x509-name"));
    assert!(san.contains(&format!("<ca>\n{}</ca>\n", x509::to_pem(&certs(SAN_ONLY)[0].der))));
    // The CN's own spelling goes into verify-x509-name (OpenVPN compares it exactly).
    let upper = SoftEtherInput { host: "VPN.EXAMPLE.COM".into(), ..input() }.validate().unwrap();
    let config = openvpn_config(&upper, &ApprovedChain::from_chain(&certs(SELF_SIGNED), "VPN.EXAMPLE.COM").unwrap());
    assert!(config.contains("remote VPN.EXAMPLE.COM 5555\nnobind\nauth-user-pass\nverify-x509-name vpn.example.com name\n"));
}

#[test]
fn an_ipv6_host_is_bracketed_only_in_the_comment() {
    let v6 = SoftEtherInput { host: "2001:db8::1".into(), ..input() }.validate().unwrap();
    let config = openvpn_config(&v6, &ApprovedChain::from_chain(&certs(SAN_ONLY), "2001:db8::1").unwrap());
    assert!(config.starts_with("# SoftEther: [2001:db8::1]:5555 HUB SALES\n"));
    assert!(config.contains("\nremote 2001:db8::1 5555\n"));
}

#[test]
fn the_generated_config_passes_the_openvpn_validator_on_every_os() {
    for pem in [SELF_SIGNED, SAN_ONLY, CHAIN] {
        let config = config_of(pem);
        for os in TargetOs::ALL {
            let result = OpenVPNValidator.validate_full_for(os, &config, &HashSet::new());
            assert_eq!(result.all_issues(), [], "{os:?}");
            assert!(result.risky.is_empty(), "{os:?}: {:?}", result.risky);
        }
    }
}

#[test]
fn linvpn_can_plan_the_generated_config() {
    let c = Connection::new("Office", VPNKind::Openvpn);
    let config = config_of(SELF_SIGNED);
    let caps = Caps::default();
    let input = Input {
        connection: &c,
        config: config.as_bytes(),
        user: "linvpn-dev",
        uid: 1001,
        runtime_dir: Path::new("/run/user/1001/linvpn/nm/u"),
        caps: &caps,
        client_cert: nm_plan::ImportedCert::None,
    };
    let plan = nm_plan::plan(&input).unwrap();
    let NmValue::StrDict(data) = &plan.settings["vpn"]["data"] else { panic!("no vpn data") };
    assert_eq!(data["connection-type"], "password");
    assert!(data["remote"].starts_with("vpn.example.com:5555"), "{}", data["remote"]);
}

#[test]
fn a_wizard_config_is_recognised_by_its_first_line() {
    assert!(is_softether_config(&config_of(SELF_SIGNED)));
    assert!(is_softether_config(&format!("\u{feff}{CONFIG_MARKER} x")));
    assert!(!is_softether_config("client\n# SoftEther: vpn.example.com:5555 HUB SALES\n"));
    assert!(!is_softether_config("client\ndev tun\n"));
}

// MARK: - Approval warnings

#[test]
fn host_names_match_the_cn_or_a_san_dns_name_with_a_leftmost_wildcard() {
    let se = &certs(SELF_SIGNED)[0];
    assert!(host_matches(se, "vpn.example.com") && host_matches(se, "VPN.example.com"));
    assert!(!host_matches(se, "other.example.com"));
    let san = &certs(SAN_ONLY)[0];
    assert!(host_matches(san, "vpn.example.com"));
    assert!(host_matches(san, "other.example.com"));
    assert!(!host_matches(san, "a.b.example.com"));
    assert!(!host_matches(san, "example.com"));
    assert!(!host_matches(san, "192.0.2.10"));
}

#[test]
fn the_warnings_name_self_signed_a_foreign_host_and_the_validity() {
    english();
    let self_signed = "Self-signed: only you can check that this is the right server. Compare the fingerprint with the server's administrator.";
    let chain = ApprovedChain::from_chain(&certs(SELF_SIGNED), "vpn.example.com").unwrap();
    let valid = chain.leaf.not_before + DAY;
    assert_eq!(approval_warnings(&chain, "vpn.example.com", valid), [self_signed]);
    assert_eq!(
        approval_warnings(&chain, "192.0.2.10", valid),
        [self_signed, "The certificate is not issued to 192.0.2.10."]
    );
    assert_eq!(
        approval_warnings(&chain, "vpn.example.com", chain.leaf.not_after + 1),
        [self_signed, "The certificate has expired."]
    );
    assert_eq!(
        approval_warnings(&chain, "vpn.example.com", chain.leaf.not_before - 1),
        [self_signed, "The certificate is not valid yet."]
    );
    let issued = ApprovedChain::from_chain(&certs(CHAIN), "vpn.example.com").unwrap();
    assert!(approval_warnings(&issued, "vpn.example.com", issued.leaf.not_before + DAY).is_empty());
}
```

Also add the fixture `crates/core/tests/fixtures/certs/softether-chain-san-only.pem` (a CA-issued leaf, CN `SoftEther VPN Server`, SAN `DNS:vpn.example.com`, then its CA; made like `softether-chain.pem` in Task 1 with `-subj "/O=Example/CN=SoftEther VPN Server"` for the leaf; the keys deleted), `const CHAIN_SAN_ONLY` for it, and these tests: `a_ca_issued_leaf_without_the_host_as_its_cn_is_refused` (`ApprovedChain::from_chain(&chain, "vpn.example.com") == Err(ChainError::NameNotInCommonName)`; `softether-chain.pem` with host `192.0.2.10` refused too; a self-signed SAN-only leaf accepted) `a_wildcard_san_never_matches_an_ipv6_host` and `a_ca_issued_leaf_always_gets_verify_x509_name_so_the_config_fails_closed` (an `ApprovedChain` built by hand with a CA-issued leaf whose CN is not the host still gets `verify-x509-name`: the leaf's CN when it is a plain host name, else the host, which never matches; a CN with a newline is never written); `the_chain_errors_say_what_to_do` also checks the `NameNotInCommonName` text. Rule (review of Task 3): a CA-issued leaf without the host as its CN would leave only the `<ca>` pin, which accepts every certificate of that CA; `peer-fingerprint` cannot pin the leaf because LinVPN's `nm_plan` refuses it (`nm_plan/openvpn.rs`, `reason_server_check`), so the chain is refused instead.

- [ ] **Step 2: Run it** — `cargo test -p macvpn-core --test softether` → fails to compile (`ApprovedChain`, `ca_choice`, … not found).

- [ ] **Step 3: Implement** — extend `crates/core/src/softether.rs`. Change the imports to:

```rust
use crate::l10n::{self, Arg};
use crate::x509::{self, Certificate, Validity};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
```

Add after `MAX_LABEL_BYTES`:

```rust
/// Every config the wizard writes starts with this line prefix (informational; the failure reason uses it to tell a
/// wizard connection from others).
pub const CONFIG_MARKER: &str = "# SoftEther:";
/// AES-GCM for servers that negotiate, CBC for older SoftEther servers that do not.
const DATA_CIPHERS: &str = "AES-256-GCM:AES-128-GCM:AES-256-CBC:AES-128-CBC";
/// What an older SoftEther server without cipher negotiation runs.
const DATA_CIPHERS_FALLBACK: &str = "AES-128-CBC";
```

Add at the end of the file:

```rust
/// Why a chain cannot be pinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainError {
    /// The server sent no certificate.
    NoCertificate,
    /// A single certificate that is not self-signed: the server did not send its CA.
    MissingCa,
    /// A CA-issued leaf whose common name is not the host. OpenVPN's `verify-x509-name … name` checks only the CN,
    /// so without it the `<ca>` pin would accept any certificate of that CA; `peer-fingerprint` would pin the leaf,
    /// but LinVPN's NetworkManager plugin refuses it, so such a server is not set up automatically.
    NameNotInCommonName,
}

impl ChainError {
    /// The plain-words text (a literal key per arm).
    pub fn message(self) -> String {
        match self {
            ChainError::NoCertificate => l10n::tr("The server sent no certificate.", &[]),
            ChainError::MissingCa => l10n::tr(
                "The server did not send its CA certificate, so the connection cannot be set up automatically. Write an OpenVPN config by hand instead.",
                &[],
            ),
            ChainError::NameNotInCommonName => l10n::tr(
                "The server's certificate is issued by a CA but does not carry this server name as its common name (CN), so the connection cannot be pinned to this server on every system. Write an OpenVPN config by hand instead.",
                &[],
            ),
        }
    }
}

/// The certificate pinned as the inline `<ca>`: the leaf itself when it is self-signed (the user approves its exact
/// fingerprint, so no signature check is needed here), else the last certificate the server sent (the top of its
/// chain). `chain` is in the server's order, the leaf first.
pub fn ca_choice(chain: &[Certificate]) -> Result<&Certificate, ChainError> {
    let leaf = chain.first().ok_or(ChainError::NoCertificate)?;
    if leaf.self_issued {
        return Ok(leaf);
    }
    match chain.last() {
        Some(top) if chain.len() > 1 => Ok(top),
        _ => Err(ChainError::MissingCa),
    }
}

/// The server certificate the user approves (`leaf`, its fingerprint is what is shown) and the one pinned (`ca`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedChain {
    pub leaf: Certificate,
    pub ca: Certificate,
}

impl ApprovedChain {
    /// The leaf and [`ca_choice`] of a chain in the server's order, for `host`. A CA-issued leaf must carry `host`
    /// as its CN ([`ChainError::NameNotInCommonName`]), so the config's `verify-x509-name` ties the connection to
    /// this server and not to every certificate of the CA; a self-signed leaf is pinned exactly by `<ca>` itself.
    pub fn from_chain(chain: &[Certificate], host: &str) -> Result<ApprovedChain, ChainError> {
        let leaf = chain.first().ok_or(ChainError::NoCertificate)?;
        let ca = ca_choice(chain)?;
        if !leaf.self_issued && cn_of(leaf, host).is_none() {
            return Err(ChainError::NameNotInCommonName);
        }
        Ok(ApprovedChain { leaf: leaf.clone(), ca: ca.clone() })
    }
}

/// Whether the certificate is issued to `host`: its CN, or a subjectAltName DNS name (a leftmost `*.` wildcard
/// covers exactly one label, never an IP literal), compared case-insensitively.
pub fn host_matches(certificate: &Certificate, host: &str) -> bool {
    cn_of(certificate, host).is_some() || certificate.dns_names.iter().any(|name| dns_name_matches(name, host))
}

/// The leaf's CN when it equals `host` (case-insensitive), in the certificate's own spelling.
fn cn_of<'a>(certificate: &'a Certificate, host: &str) -> Option<&'a str> {
    certificate.common_name.as_deref().filter(|cn| cn.eq_ignore_ascii_case(host))
}

fn dns_name_matches(pattern: &str, host: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if host.parse::<Ipv4Addr>().is_ok() || host.contains(':') {
            return false;
        }
        return host.split_once('.').is_some_and(|(first, rest)| !first.is_empty() && rest.eq_ignore_ascii_case(suffix));
    }
    pattern.eq_ignore_ascii_case(host)
}

/// The OpenVPN config of the spec's "Generated configuration": TCP to the listener, `auth-user-pass`,
/// `verify-x509-name <name> name` (see `verify_name`), the cipher lines for servers with and without negotiation, and
/// the approved CA inline. No `persist-key` (deprecated in OpenVPN 2.7) and no `persist-tun` (the app reconnects).
///
/// Injection-safe: the host and HUB come from [`ValidInput`] (no control characters, so no new line), a CN is
/// written only when it is a plain host name, and the `<ca>` block is rebuilt from the parsed DER with
/// [`x509::to_pem`] (base64 only, so it can never close the block early); the server's raw text is never pasted.
pub fn openvpn_config(input: &ValidInput, chain: &ApprovedChain) -> String {
    let host = &input.host;
    let mut lines = vec![
        format!("{CONFIG_MARKER} {}:{} HUB {}", url_host(host), input.port, input.hub),
        "client".to_string(),
        "dev tun".to_string(),
        "proto tcp-client".to_string(),
        format!("remote {host} {}", input.port),
        "nobind".to_string(),
        "auth-user-pass".to_string(),
    ];
    if let Some(name) = verify_name(&chain.leaf, host) {
        lines.push(format!("verify-x509-name {name} name"));
    }
    lines.push(format!("data-ciphers {DATA_CIPHERS}"));
    lines.push(format!("data-ciphers-fallback {DATA_CIPHERS_FALLBACK}"));
    lines.push("auth SHA1".to_string());
    lines.push("<ca>".to_string());
    let mut config = lines.join("\n");
    config.push('\n');
    config.push_str(&x509::to_pem(&chain.ca.der));
    config.push_str("</ca>\n");
    config
}

/// The name for `verify-x509-name … name` (OpenVPN compares it with the leaf's CN exactly), or `None` for none.
/// A self-signed leaf is pinned exactly by `<ca>`, so it gets one only when its CN is the host (the CN's own
/// spelling). A CA-issued leaf always gets one, fail-closed: its own CN when that is a plain host name
/// ([`valid_host`]; [`ApprovedChain::from_chain`] guarantees it is the host), else the host itself, which then can
/// never match, so OpenVPN refuses the server rather than accept any certificate of the CA.
fn verify_name<'a>(leaf: &'a Certificate, host: &'a str) -> Option<&'a str> {
    if leaf.self_issued {
        return cn_of(leaf, host);
    }
    Some(leaf.common_name.as_deref().filter(|cn| valid_host(cn)).unwrap_or(host))
}

/// The approval's warnings, in this order: self-signed; not issued to `host`; expired or not valid yet at `now`
/// (Unix seconds; shown, not blocking).
pub fn approval_warnings(chain: &ApprovedChain, host: &str, now: i64) -> Vec<String> {
    let leaf = &chain.leaf;
    let mut warnings = Vec::new();
    if leaf.self_issued {
        warnings.push(l10n::tr(
            "Self-signed: only you can check that this is the right server. Compare the fingerprint with the server's administrator.",
            &[],
        ));
    }
    if !host_matches(leaf, host) {
        warnings.push(l10n::tr("The certificate is not issued to %@.", &[Arg::Str(host)]));
    }
    match x509::validity(leaf.not_before, leaf.not_after, now) {
        Validity::Expired => warnings.push(l10n::tr("The certificate has expired.", &[])),
        Validity::NotYetValid => warnings.push(l10n::tr("The certificate is not valid yet.", &[])),
        Validity::Valid | Validity::ExpiresSoon { .. } => {}
    }
    warnings
}

/// Whether `config` was written by the wizard: its first line starts with [`CONFIG_MARKER`] (a BOM ignored).
pub fn is_softether_config(config: &str) -> bool {
    config.trim_start_matches('\u{feff}').starts_with(CONFIG_MARKER)
}
```

Add to `strings.json`:

```json
    "The server sent no certificate.": {
      "hu": "A szerver nem küldött tanúsítványt.",
      "scope": "app"
    },
    "The server did not send its CA certificate, so the connection cannot be set up automatically. Write an OpenVPN config by hand instead.": {
      "hu": "A szerver nem küldte el a CA-tanúsítványát, ezért a kapcsolat nem állítható be automatikusan. Írj helyette kézzel OpenVPN-konfigurációt.",
      "scope": "app"
    },
    "Self-signed: only you can check that this is the right server. Compare the fingerprint with the server's administrator.": {
      "hu": "Saját aláírású: csak te ellenőrizheted, hogy ez a jó szerver. Egyeztesd az ujjlenyomatot a szerver rendszergazdájával.",
      "scope": "app"
    },
    "The certificate is not issued to %@.": {
      "hu": "A tanúsítványt nem erre a névre állították ki: %@.",
      "scope": "app"
    },
    "The certificate has expired.": {
      "hu": "A tanúsítvány lejárt.",
      "scope": "app"
    },
    "The certificate is not valid yet.": {
      "hu": "A tanúsítvány még nem érvényes.",
      "scope": "app"
    },
    "The server's certificate is issued by a CA but does not carry this server name as its common name (CN), so the connection cannot be pinned to this server on every system. Write an OpenVPN config by hand instead.": {
      "hu": "A szerver tanúsítványát egy CA állította ki, de a köznapi neve (CN) nem ez a szervernév, ezért a kapcsolat nem köthető minden rendszeren ehhez a szerverhez. Írj helyette kézzel OpenVPN-konfigurációt.",
      "scope": "app"
    }
```

- [ ] **Step 4: Run** — `cargo test -p macvpn-core --test softether` → all pass (27). If `the_generated_config_passes_the_openvpn_validator_on_every_os` reports a risky or forbidden directive on one OS, stop and report it: the spec states every directive is SAFE on all three (`validators/openvpn.rs` ~840 `verify-x509-name`, ~874 cipher/auth list). `cargo test -p macvpn-app-core --test l10n_coverage` → pass. `cargo clippy -p macvpn-core --all-targets -- -D warnings`.

- [ ] **Step 5: Commit**

```bash
git add crates/core/src/softether.rs crates/core/tests/softether.rs crates/core/l10n/strings.json
git commit -m "core: SoftEther CA choice, OpenVPN config and approval warnings" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 4: platform-api — reading a server's certificate chain with curl

**Files:**
- Create: `crates/platform-api/src/curl/peer.rs`
- Modify: `crates/platform-api/src/curl/mod.rs` (line 10-11: add `pub mod peer;` after `pub mod http;`; extend the module doc's first sentence with "the certificate chain of a TLS server ([`peer`], the SoftEther wizard)"), `crates/core/l10n/strings.json`
- Test: `crates/platform-api/tests/curl_peer.rs`

- [ ] **Step 1: Write the failing test** — `crates/platform-api/tests/curl_peer.rs`:

```rust
//! Reading a TLS server's certificate chain with the system's curl (the SoftEther wizard): the fixed argument list
//! (no shell, `-k`, `--proto =https`, bracketed IPv6), the `%{certs}` parsing and curl's exit codes. Portable: a
//! scripted runner plays curl, nothing is started.

use macvpn_core::l10n::AppLanguage;
use macvpn_core::x509;
use macvpn_platform_api::curl::peer::{CurlPeerCertificates, PEER_CERT_MAX_TIME, PeerCertError, PeerCertificates};
use macvpn_platform_api::curl::{CommandError, CommandResult, CommandRunner, Curl};
use std::sync::{Arc, Mutex};

const SELF_SIGNED: &str = include_str!("../../core/tests/fixtures/certs/softether-self-signed.pem");
const CHAIN: &str = include_str!("../../core/tests/fixtures/certs/softether-chain.pem");

type Call = (String, Vec<String>, Option<String>);

#[derive(Default)]
struct Script {
    answer: Mutex<Option<Result<CommandResult, CommandError>>>,
    calls: Mutex<Vec<Call>>,
}

struct Runner(Arc<Script>);

impl CommandRunner for Runner {
    fn run(&self, exe: &str, args: &[String], stdin: Option<&str>) -> Result<CommandResult, CommandError> {
        self.0.calls.lock().unwrap().push((exe.to_string(), args.to_vec(), stdin.map(String::from)));
        self.0.answer.lock().unwrap().take().unwrap_or_else(|| Ok(CommandResult::exit(0)))
    }
}

fn reader(answer: Result<CommandResult, CommandError>) -> (CurlPeerCertificates, Arc<Script>) {
    reader_with_null_device(answer, "/dev/null")
}

fn reader_with_null_device(
    answer: Result<CommandResult, CommandError>,
    null_device: &'static str,
) -> (CurlPeerCertificates, Arc<Script>) {
    let script = Arc::new(Script { answer: Mutex::new(Some(answer)), calls: Mutex::default() });
    let curl = Curl {
        executable: "/usr/bin/curl".into(),
        extra_args: vec!["--ssl-revoke-best-effort"],
        private_dir: |_| Err("not used".into()),
        temp_base: || Err("not used".into()),
    };
    (CurlPeerCertificates::new(Box::new(Runner(script.clone())), curl, "MacVPN/test".into(), null_device), script)
}

/// curl's `%{certs}`: per certificate some `Name:value` lines, then `Cert:` directly followed by the PEM block.
fn certs_output(pem: &str) -> String {
    pem.split_inclusive("-----END CERTIFICATE-----\n")
        .map(|block| format!("Subject:CN = vpn.example.com\nIssuer:CN = x\nVersion:2\nCert:{block}"))
        .collect()
}

#[test]
fn one_fixed_curl_run_reads_the_chain_without_verification_or_credentials() {
    let (r, script) = reader(Ok(CommandResult::stdout(&certs_output(SELF_SIGNED))));
    assert_eq!(r.peer_certificates("vpn.example.com", 5555), Ok(x509::pem_certificates(SELF_SIGNED)));
    let calls = script.calls.lock().unwrap();
    assert_eq!(calls.len(), 1, "no retry");
    let (exe, args, stdin) = &calls[0];
    assert_eq!(exe, "/usr/bin/curl");
    assert_eq!(*stdin, None);
    assert_eq!(args[0], "-q", "no .curlrc");
    assert!(args.windows(2).any(|w| w == ["--proto", "=https"]));
    let i = args.iter().position(|a| a == "--max-time").unwrap();
    assert_eq!(args[i + 1], (PEER_CERT_MAX_TIME as i64).to_string());
    assert_eq!(args[i + 2], "--ssl-revoke-best-effort", "the flavour's extra arguments");
    let tail: Vec<&str> = args[args.len() - 7..].iter().map(String::as_str).collect();
    assert_eq!(
        tail,
        ["--insecure", "--output", "/dev/null", "--write-out", "%{certs}", "--", "https://vpn.example.com:5555/"]
    );
    assert!(!args.iter().any(|a| a == "--config" || a.contains("Authorization") || a == "--user"));
}

#[test]
fn the_body_goes_to_the_null_device_the_platform_names() {
    // Windows' reader passes `NUL`; platform-api itself has no OS cfg.
    let (r, script) = reader_with_null_device(Ok(CommandResult::stdout(&certs_output(SELF_SIGNED))), "NUL");
    r.peer_certificates("vpn.example.com", 5555).unwrap();
    let args = &script.calls.lock().unwrap()[0].1;
    assert!(args.windows(2).any(|w| w == ["--output", "NUL"]));
}

#[test]
fn an_ipv6_host_is_bracketed_in_the_url() {
    let (r, script) = reader(Ok(CommandResult::stdout(&certs_output(SELF_SIGNED))));
    r.peer_certificates("2001:db8::1", 443).unwrap();
    assert_eq!(script.calls.lock().unwrap()[0].1.last().unwrap(), "https://[2001:db8::1]:443/");
}

#[test]
fn a_chain_comes_back_in_the_servers_order() {
    let (r, _) = reader(Ok(CommandResult::stdout(&certs_output(CHAIN))));
    let chain = r.peer_certificates("vpn.example.com", 443).unwrap();
    assert_eq!(chain, x509::pem_certificates(CHAIN));
    assert_eq!(chain.len(), 2);
}

#[test]
fn certificates_read_before_a_later_failure_still_count() {
    // The handshake worked, then the HTTP part failed (curl 56): the chain is what was asked for.
    let (r, _) = reader(Ok(CommandResult { exit_code: 56, stdout: certs_output(SELF_SIGNED), stderr: String::new() }));
    assert_eq!(r.peer_certificates("vpn.example.com", 5555), Ok(x509::pem_certificates(SELF_SIGNED)));
}

#[test]
fn curl_failures_become_plain_errors() {
    for (code, expected) in [
        (6, PeerCertError::HostNotFound),
        (7, PeerCertError::Refused),
        (28, PeerCertError::TimedOut),
        (35, PeerCertError::NotTls),
        (47, PeerCertError::Failed("curl 47".into())),
    ] {
        let (r, _) = reader(Ok(CommandResult::exit(code)));
        assert_eq!(r.peer_certificates("vpn.example.com", 5555), Err(expected), "curl {code}");
    }
    let (r, _) = reader(Ok(CommandResult::stdout("Subject:garbage\nCert:-----BEGIN CERTIFICATE-----\n!!\n")));
    assert_eq!(r.peer_certificates("vpn.example.com", 5555), Err(PeerCertError::NoCertificate));
    let (r, _) = reader(Err(CommandError::TimedOut("/usr/bin/curl".into())));
    assert_eq!(r.peer_certificates("vpn.example.com", 5555), Err(PeerCertError::TimedOut));
}

#[test]
fn an_output_at_the_size_limit_is_refused_rather_than_a_cut_off_chain() {
    // The runners keep at most this much of curl's output: a chain that reaches the limit may have been cut off.
    let mut output = certs_output(CHAIN);
    output.push_str(&"x".repeat(x509::MAX_PEM_BYTES - output.len()));
    let (r, _) = reader(Ok(CommandResult::stdout(&output)));
    assert_eq!(r.peer_certificates("vpn.example.com", 5555), Err(PeerCertError::TooLarge));
    output.push('x');
    let (r, _) = reader(Ok(CommandResult { exit_code: 23, stdout: output, stderr: String::new() }));
    assert_eq!(r.peer_certificates("vpn.example.com", 5555), Err(PeerCertError::TooLarge));
}

#[test]
fn an_invalid_host_or_port_never_reaches_curl() {
    for (host, port) in [("vpn.example.com/x", 5555), ("-o /tmp/x", 5555), ("vpn.example.com", 0)] {
        let (r, script) = reader(Ok(CommandResult::exit(0)));
        assert_eq!(r.peer_certificates(host, port), Err(PeerCertError::InvalidHost), "{host}");
        assert!(script.calls.lock().unwrap().is_empty());
    }
}

#[test]
fn the_errors_say_what_to_check() {
    AppLanguage::set_thread_override(Some(AppLanguage::En));
    assert_eq!(PeerCertError::HostNotFound.message(), "The host name was not found. Check the spelling.");
    assert_eq!(PeerCertError::Refused.message(), "Nothing answers on this port (connection refused). Check the port.");
    assert_eq!(PeerCertError::TimedOut.message(), "The server did not answer in time.");
    assert_eq!(PeerCertError::NotTls.message(), "The server on this port is not a TLS server. Check the port.");
    assert_eq!(PeerCertError::NoCertificate.message(), "The server sent no certificate.");
    assert_eq!(PeerCertError::TooLarge.message(), "The server sent too much certificate data.");
    assert_eq!(PeerCertError::Failed("curl 47".into()).message(), "The certificate could not be read (curl 47).");
    assert_eq!(
        PeerCertError::InvalidHost.message(),
        "Enter the host name or IP address of the server (no https://, path or spaces)."
    );
    assert_eq!(PeerCertError::TimedOut.to_string(), PeerCertError::TimedOut.message());
    AppLanguage::set_thread_override(None);
}
```

- [ ] **Step 2: Run it** — `cargo test -p macvpn-platform-api --test curl_peer` → fails to compile (`unresolved import macvpn_platform_api::curl::peer`).

- [ ] **Step 3: Implement** — `crates/platform-api/src/curl/peer.rs`:

```rust
//! The certificate chain of a TLS server, read with the system's curl (the SoftEther wizard, spec
//! `2026-12-15-softether-wizard-design.md`). One run, no retry (the user waits for it), no shell: a fixed argument
//! list after the shared base arguments (`-q`, `--proto =https`, no redirects, `--max-time`), then `--insecure`
//! (the certificate is only read here; the trust comes from the user's approval of its fingerprint),
//! `--output <null device>` (the platform's, given to [`CurlPeerCertificates::new`]) and `--write-out %{certs}`, whose PEM blocks are the chain. No credential is sent. The
//! host was checked by [`softether::valid_host`] and an IPv6 literal goes in brackets.
//!
//! The certificates count whenever curl printed them, even if the HTTP part failed afterwards: only the handshake
//! matters. Nothing here logs.

use super::http::CurlHttpClient;
use super::{CommandError, CommandRunner, Curl};
use macvpn_core::l10n::{self, Arg};
use macvpn_core::softether::{self, Field};
use macvpn_core::x509::{self, Certificate};

/// curl's `--max-time` for one read, in seconds.
pub const PEER_CERT_MAX_TIME: f64 = 15.0;

/// Why the chain could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerCertError {
    /// The host or port did not pass the wizard's rules (curl was not run).
    InvalidHost,
    /// curl 6.
    HostNotFound,
    /// curl 7.
    Refused,
    /// curl 28, or the runner's own time limit.
    TimedOut,
    /// curl 35: the TLS handshake failed.
    NotTls,
    /// curl printed as much as the runner keeps (or more): the chain may be cut off, so none is returned.
    TooLarge,
    /// curl succeeded but printed no readable certificate (an older curl without `%{certs}`, or garbage).
    NoCertificate,
    /// Anything else: curl's exit code or the runner's error, for the message.
    Failed(String),
}

impl PeerCertError {
    /// The plain-words text shown above the wizard's buttons (a literal key per arm).
    pub fn message(&self) -> String {
        match self {
            PeerCertError::InvalidHost => Field::Host.message(),
            PeerCertError::HostNotFound => l10n::tr("The host name was not found. Check the spelling.", &[]),
            PeerCertError::Refused => {
                l10n::tr("Nothing answers on this port (connection refused). Check the port.", &[])
            }
            PeerCertError::TimedOut => l10n::tr("The server did not answer in time.", &[]),
            PeerCertError::NotTls => l10n::tr("The server on this port is not a TLS server. Check the port.", &[]),
            PeerCertError::NoCertificate => l10n::tr("The server sent no certificate.", &[]),
            PeerCertError::TooLarge => l10n::tr("The server sent too much certificate data.", &[]),
            PeerCertError::Failed(detail) => l10n::tr("The certificate could not be read (%@).", &[Arg::Str(detail)]),
        }
    }
}

impl std::fmt::Display for PeerCertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for PeerCertError {}

/// Reads the certificate chain a TLS server presents (the leaf first). Behind a trait so app-core's tests can play
/// the server.
pub trait PeerCertificates: Send + Sync {
    /// The chain `host:port` presents, the leaf first. `host` must pass [`softether::valid_host`] and `port` must
    /// not be 0, otherwise [`PeerCertError::InvalidHost`] comes back without a connection.
    fn peer_certificates(&self, host: &str, port: u16) -> Result<Vec<Certificate>, PeerCertError>;
}

/// [`PeerCertificates`] over this OS' curl (see the module docs).
pub struct CurlPeerCertificates {
    runner: Box<dyn CommandRunner>,
    curl: Curl,
    user_agent: String,
    null_device: &'static str,
}

impl CurlPeerCertificates {
    /// The reader over `runner` (which brings the environment and the time limit) and the curl flavour. The
    /// response body (not needed) goes to `null_device`: `/dev/null` on macOS and Linux, `NUL` on Windows.
    pub fn new(runner: Box<dyn CommandRunner>, curl: Curl, user_agent: String, null_device: &'static str) -> Self {
        CurlPeerCertificates { runner, curl, user_agent, null_device }
    }

    fn arguments(&self, host: &str, port: u16) -> Vec<String> {
        let mut args =
            CurlHttpClient::base_arguments(None, PEER_CERT_MAX_TIME, &self.user_agent, &self.curl.extra_args);
        args.extend(["--insecure", "--output", self.null_device, "--write-out", "%{certs}", "--"].map(String::from));
        args.push(format!("https://{}:{port}/", softether::url_host(host)));
        args
    }
}

/// curl's exit code (no certificate printed) as an error.
fn exit_error(code: i32) -> PeerCertError {
    match code {
        6 => PeerCertError::HostNotFound,
        7 => PeerCertError::Refused,
        28 => PeerCertError::TimedOut,
        35 => PeerCertError::NotTls,
        code => PeerCertError::Failed(format!("curl {code}")),
    }
}

impl PeerCertificates for CurlPeerCertificates {
    fn peer_certificates(&self, host: &str, port: u16) -> Result<Vec<Certificate>, PeerCertError> {
        if !softether::valid_host(host) || port == 0 {
            return Err(PeerCertError::InvalidHost);
        }
        let result =
            self.runner.run(&self.curl.executable, &self.arguments(host, port), None).map_err(|e| match e {
                CommandError::TimedOut(_) => PeerCertError::TimedOut,
                other => PeerCertError::Failed(other.to_string()),
            })?;
        // The runners keep at most `MAX_PEM_BYTES` of output: at the limit the chain may be cut off.
        if result.stdout.len() >= x509::MAX_PEM_BYTES {
            return Err(PeerCertError::TooLarge);
        }
        let chain = x509::pem_certificates(&result.stdout);
        if !chain.is_empty() {
            return Ok(chain);
        }
        if result.exit_code != 0 {
            return Err(exit_error(result.exit_code));
        }
        Err(PeerCertError::NoCertificate)
    }
}
```

Add to `strings.json`:

```json
    "The host name was not found. Check the spelling.": {
      "hu": "A szerver neve nem található. Ellenőrizd a beírást.",
      "scope": "app"
    },
    "Nothing answers on this port (connection refused). Check the port.": {
      "hu": "Ezen a porton semmi nem válaszol (a kapcsolatot elutasította). Ellenőrizd a portot.",
      "scope": "app"
    },
    "The server did not answer in time.": {
      "hu": "A szerver nem válaszolt időben.",
      "scope": "app"
    },
    "The server on this port is not a TLS server. Check the port.": {
      "hu": "Ezen a porton nem TLS-szerver fut. Ellenőrizd a portot.",
      "scope": "app"
    },
    "The certificate could not be read (%@).": {
      "hu": "A tanúsítványt nem sikerült beolvasni (%@).",
      "scope": "app"
    },
    "The server sent too much certificate data.": {
      "hu": "A szerver túl sok tanúsítványadatot küldött.",
      "scope": "app"
    }
```

- [ ] **Step 4: Run** — `cargo test -p macvpn-platform-api --test curl_peer` → 9 passed; `cargo test -p macvpn-platform-api` (the other curl tests unchanged) → pass; `cargo test -p macvpn-app-core --test l10n_coverage` → pass; `cargo clippy -p macvpn-platform-api --all-targets -- -D warnings`.

- [ ] **Step 5: Commit**

```bash
git add crates/platform-api/src/curl/peer.rs crates/platform-api/src/curl/mod.rs crates/platform-api/tests/curl_peer.rs crates/core/l10n/strings.json
git commit -m "platform-api: read a TLS server's certificate chain with curl" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 5: the platform's certificate reader (macOS, Windows, Linux)

**Files:**
- Modify: `crates/platform-api/src/lib.rs` (trait `Platform`, after `fn https_catalog_fetcher` ~98)
- Modify: `crates/platform-mac/src/command.rs` (`with_output_cap`), `crates/platform-mac/src/http.rs` (after `mac_curl` ~16-23), `crates/platform-mac/src/api/mod.rs` (after `https_catalog_fetcher` ~186-192)
- Modify: `crates/platform-win/src/win/https.rs` (after `catalog_fetcher` ~22-24), `crates/platform-win/src/win/platform.rs` (after `https_catalog_fetcher` ~283-289)
- Modify: `crates/platform-linux/src/lin/curl_runner.rs` (after `catalog_fetcher` ~54-56), `crates/platform-linux/src/lin/platform.rs` (after `https_catalog_fetcher` ~278-283)
- Test: `crates/platform-mac/tests/api.rs`

- [ ] **Step 1: Write the failing test** — append to `crates/platform-mac/tests/api.rs`:

```rust
/// The SoftEther wizard's reader is the shared curl reader: a host that fails the wizard's rules is refused before
/// curl runs (so this test starts no process).
#[test]
fn the_certificate_reader_refuses_an_invalid_host_without_running_curl() {
    use macvpn_platform_api::curl::peer::PeerCertError;
    let reader = MacPlatform::new(true).peer_certificate_reader();
    assert_eq!(reader.peer_certificates("https://vpn.example.com", 5555), Err(PeerCertError::InvalidHost));
    assert_eq!(reader.peer_certificates("vpn.example.com", 0), Err(PeerCertError::InvalidHost));
}
```

- [ ] **Step 2: Run it** — `cargo test -p macvpn-platform-mac --test api the_certificate_reader` → fails to compile (`no method named peer_certificate_reader`).

- [ ] **Step 3: Implement**

`crates/platform-api/src/lib.rs` — in `trait Platform`, after `fn https_catalog_fetcher(&self) -> Arc<dyn CatalogFetcher>;`:

```rust
    /// Reads a TLS server's certificate chain (the SoftEther wizard): the shared curl reader over this OS' curl.
    fn peer_certificate_reader(&self) -> Arc<dyn curl::peer::PeerCertificates>;
```

`crates/platform-mac/src/command.rs` — `ProcessCommandRunner::with_output_cap(bytes)` (opt-in; keeps at most `bytes` of stdout and of stderr and still drains the pipes, like the Windows and Linux runners' `OUTPUT_CAP`; tested in `crates/platform-mac/tests/command.rs`).

`crates/platform-mac/src/http.rs` — add the imports `use macvpn_core::x509::MAX_PEM_BYTES;` and `use macvpn_platform_api::curl::peer::{CurlPeerCertificates, PEER_CERT_MAX_TIME};` and after `mac_curl()`:

```rust
/// The SoftEther wizard's certificate reader: `/usr/bin/curl` with curl's fixed environment, stopped by the runner
/// 30 s after curl's own `--max-time` at the latest, keeping at most [`MAX_PEM_BYTES`] of its output.
pub fn peer_certificates() -> CurlPeerCertificates {
    CurlPeerCertificates::new(
        Box::new(
            ProcessCommandRunner::new(PEER_CERT_MAX_TIME + 30.0)
                .with_environment(CurlHttpClient::environment())
                .with_output_cap(MAX_PEM_BYTES),
        ),
        mac_curl(),
        format!("MacVPN/{}", env!("CARGO_PKG_VERSION")),
        "/dev/null",
    )
}
```

`crates/platform-mac/src/api/mod.rs` — add `use macvpn_platform_api::curl::peer::PeerCertificates;` and in `impl Platform for MacPlatform`, after `https_catalog_fetcher`:

```rust
    /// `/usr/bin/curl` (also in the sandbox: the user typed the server, nothing reaches a team's server).
    fn peer_certificate_reader(&self) -> Arc<dyn PeerCertificates> {
        Arc::new(crate::http::peer_certificates())
    }
```

`crates/platform-win/src/win/https.rs` — extend the imports with `use macvpn_platform_api::curl::peer::{CurlPeerCertificates, PEER_CERT_MAX_TIME};` and after `catalog_fetcher()`:

```rust
/// The SoftEther wizard's certificate reader over System32's `curl.exe`.
pub(crate) fn peer_certificates() -> CurlPeerCertificates {
    CurlPeerCertificates::new(
        Box::new(WinCurlRunner::new(PEER_CERT_MAX_TIME + MARGIN_SECS)),
        windows_curl(),
        format!("WinVPN/{}", env!("CARGO_PKG_VERSION")),
        "NUL",
    )
}
```

`crates/platform-win/src/win/platform.rs` — add `use macvpn_platform_api::curl::peer::PeerCertificates;` and after `https_catalog_fetcher`:

```rust
    /// System32's `curl.exe` (also in the sandbox: the user typed the server).
    fn peer_certificate_reader(&self) -> Arc<dyn PeerCertificates> {
        Arc::new(https::peer_certificates())
    }
```

`crates/platform-linux/src/lin/curl_runner.rs` — extend the imports with `use macvpn_platform_api::curl::peer::{CurlPeerCertificates, PEER_CERT_MAX_TIME};` and after `catalog_fetcher()`:

```rust
/// The SoftEther wizard's certificate reader over `/usr/bin/curl`.
pub(crate) fn peer_certificates() -> CurlPeerCertificates {
    CurlPeerCertificates::new(
        Box::new(LinCommandRunner::new(PEER_CERT_MAX_TIME + MARGIN_SECS)),
        linux_curl(),
        user_agent(),
        "/dev/null",
    )
}
```

`crates/platform-linux/src/lin/platform.rs` — add `use macvpn_platform_api::curl::peer::PeerCertificates;` and after `https_catalog_fetcher`:

```rust
    /// `/usr/bin/curl` (also in the sandbox: the user typed the server).
    fn peer_certificate_reader(&self) -> Arc<dyn PeerCertificates> {
        Arc::new(curl_runner::peer_certificates())
    }
```

- [ ] **Step 4: Run** — `cargo test -p macvpn-platform-mac --test api the_certificate_reader` → 1 passed; `cargo clippy -p macvpn-platform-api -p macvpn-platform-mac --all-targets -- -D warnings`; `cargo clippy --target x86_64-pc-windows-msvc -p macvpn-platform-win -- -D warnings` (if the Windows target's C toolchain is missing on this Mac, run it on the Windows test machine or let CI's Windows job check it, and say which in the commit's task notes); the Linux crate is checked by CI's Linux job / the Linux test machine (`cargo clippy -p macvpn-platform-linux --all-targets -- -D warnings`).

- [ ] **Step 5: Commit**

```bash
git add crates/platform-api/src/lib.rs crates/platform-mac/src/http.rs crates/platform-mac/src/api/mod.rs crates/platform-mac/tests/api.rs crates/platform-win/src/win/https.rs crates/platform-win/src/win/platform.rs crates/platform-linux/src/lin/curl_runner.rs crates/platform-linux/src/lin/platform.rs
git commit -m "platform: the SoftEther wizard's certificate reader on macOS, Windows and Linux" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 6: app-core — inspect and create

**Files:**
- Create: `crates/app-core/src/softether_wizard.rs`
- Modify: `crates/app-core/src/lib.rs` (add `pub mod softether_wizard;` after `pub mod shared_credentials;`), `crates/app-core/src/connections.rs` (imports at the top; two methods after `create` ~1125-1139), `crates/app-core/src/deps.rs` (`SecretWriter::try_set`), `crates/app-core/src/vault_stores.rs` (`VaultSecrets::try_set`), `crates/core/l10n/strings.json`
- Test: `crates/app-core/tests/softether_wizard.rs`, `crates/app-core/tests/vault_stores.rs` (`try_set` unlocked and locked)

- [ ] **Step 1: Write the failing test** — `crates/app-core/tests/softether_wizard.rs`:

```rust
//! **New → SoftEther…** without a UI: the form is checked before any network access, the approval shows the leaf,
//! "Trust and Create" re-reads the chain and refuses a changed fingerprint, saves an OpenVPN connection with
//! `user@HUB` and the password in the secrets, selects it, and saves nothing on any failure. A fake reader plays
//! the server.

mod common;

use common::*;
use macvpn_app_core::ConnectionManager;
use macvpn_app_core::connections::ConnectionsModel;
use macvpn_app_core::deps::{ConnectionRepository, SecretField, SecretReader, SecretWriter};
use macvpn_app_core::editor::EditorDeps;
use macvpn_app_core::softether_wizard::{self, CertApprovalView, SoftEtherError};
use macvpn_core::l10n::AppLanguage;
use macvpn_core::models::{Connection, VPNKind, uuid_string};
use macvpn_core::softether::{ApprovedChain, Field, SoftEtherInput, openvpn_config};
use macvpn_core::x509::{self, Certificate};
use macvpn_platform_api::curl::peer::{PeerCertError, PeerCertificates};
use std::io;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const SELF_SIGNED: &str = include_str!("../../core/tests/fixtures/certs/softether-self-signed.pem");
const SAN_ONLY: &str = include_str!("../../core/tests/fixtures/certs/softether-san-only.pem");
const CHAIN: &str = include_str!("../../core/tests/fixtures/certs/softether-chain.pem");

/// Answers in order; records every request.
struct FakeReader {
    answers: Mutex<Vec<Result<Vec<Certificate>, PeerCertError>>>,
    calls: Mutex<Vec<(String, u16)>>,
}

impl FakeReader {
    fn new(answers: Vec<Result<Vec<Certificate>, PeerCertError>>) -> FakeReader {
        FakeReader { answers: Mutex::new(answers), calls: Mutex::default() }
    }

    fn calls(&self) -> Vec<(String, u16)> {
        self.calls.lock().unwrap().clone()
    }
}

impl PeerCertificates for FakeReader {
    fn peer_certificates(&self, host: &str, port: u16) -> Result<Vec<Certificate>, PeerCertError> {
        self.calls.lock().unwrap().push((host.to_string(), port));
        let mut answers = self.answers.lock().unwrap();
        if answers.is_empty() { Err(PeerCertError::TimedOut) } else { answers.remove(0) }
    }
}

fn certs(pem: &str) -> Vec<Certificate> {
    x509::pem_certificates(pem)
}

struct Wizard {
    fx: Fixture,
    manager: Arc<ConnectionManager>,
    model: ConnectionsModel,
}

/// A window whose clock is a day into the fixtures' validity.
fn wizard() -> Wizard {
    wizard_with(|_| None, |_| None)
}

/// [`wizard`] with another store and/or secret writer (each `None`: the fixture's own).
fn wizard_with(
    store: impl FnOnce(&Fixture) -> Option<Arc<dyn ConnectionRepository>>,
    writer: impl FnOnce(&Fixture) -> Option<Arc<dyn SecretWriter>>,
) -> Wizard {
    let fx = Fixture::new(AppLanguage::En);
    let manager = fx.manager();
    let now = certs(SELF_SIGNED)[0].not_before as f64 + 86_400.0;
    let deps = EditorDeps {
        manager: manager.clone(),
        store: store(&fx).unwrap_or_else(|| fx.store.clone()),
        secrets: fx.secrets.clone(),
        secret_writer: writer(&fx).unwrap_or_else(|| fx.secrets.clone()),
        profiles: Arc::new(MobileconfigProfiles::default()),
        clock: clock_at(now),
    };
    Wizard { model: ConnectionsModel::new(deps), manager, fx }
}

/// The fixture's store, whose `save` fails.
struct FailingSave(Arc<macvpn_core::store::ConnectionStore>);

impl ConnectionRepository for FailingSave {
    fn list(&self) -> io::Result<Vec<Connection>> {
        ConnectionRepository::list(self.0.as_ref())
    }
    fn save(&self, _connection: &Connection, _config: Option<&str>) -> io::Result<()> {
        Err(io::Error::other("disk full"))
    }
    fn load_config(&self, id: &Uuid) -> io::Result<String> {
        ConnectionRepository::load_config(self.0.as_ref(), id)
    }
    fn delete(&self, id: &Uuid) -> io::Result<()> {
        ConnectionRepository::delete(self.0.as_ref(), id)
    }
}

/// The fixture's secrets, where storing a password fails (the user name is stored).
struct FailingPassword(Arc<MemorySecrets>);

impl SecretWriter for FailingPassword {
    fn set(&self, value: &str, id: &Uuid, field: SecretField) {
        let _ = self.try_set(value, id, field);
    }
    fn try_set(&self, value: &str, id: &Uuid, field: SecretField) -> Result<(), String> {
        if field == SecretField::Password {
            return Err("the vault is locked".into());
        }
        SecretWriter::set(self.0.as_ref(), value, id, field);
        Ok(())
    }
    fn delete_all(&self, id: &Uuid) {
        SecretWriter::delete_all(self.0.as_ref(), id);
    }
    fn remove_all(&self) {
        SecretWriter::remove_all(self.0.as_ref());
    }
}

fn input() -> SoftEtherInput {
    SoftEtherInput {
        name: "Office".into(),
        host: "vpn.example.com".into(),
        port: 5555,
        hub: "SALES".into(),
        user: "alice".into(),
        password: "pw".into(),
    }
}

fn nothing_saved(w: &Wizard) {
    assert!(w.fx.store.list().unwrap().is_empty());
    assert!(w.fx.secrets.writes().is_empty());
}

#[test]
fn the_form_is_checked_before_any_network_access() {
    let w = wizard();
    let reader = FakeReader::new(vec![]);
    let bad = SoftEtherInput { host: "https://vpn.example.com".into(), port: 0, ..input() };
    let Err(SoftEtherError::Invalid { fields }) = w.model.softether_inspect(&bad, &reader) else { panic!() };
    assert_eq!(fields.iter().map(|f| f.field).collect::<Vec<_>>(), [Field::Host, Field::Port]);
    assert!(reader.calls().is_empty());
    let Err(SoftEtherError::Invalid { .. }) = w.model.softether_create(&bad, "AA", &reader) else { panic!() };
    assert!(reader.calls().is_empty());
    nothing_saved(&w);
}

#[test]
fn inspect_shows_the_leaf_with_its_warnings_and_saves_nothing() {
    let w = wizard();
    let leaf = &certs(SELF_SIGNED)[0];
    let reader = FakeReader::new(vec![Ok(certs(SELF_SIGNED))]);
    let view = w.model.softether_inspect(&input(), &reader).unwrap();
    assert_eq!(
        view,
        CertApprovalView {
            subject: "CN=vpn.example.com".into(),
            issuer: "CN=vpn.example.com".into(),
            not_before: leaf.not_before,
            not_after: leaf.not_after,
            sha256: leaf.sha256.clone(),
            warnings: vec![
                "Self-signed: only you can check that this is the right server. Compare the fingerprint with the server's administrator."
                    .into()
            ],
        }
    );
    assert_eq!(reader.calls(), [("vpn.example.com".to_string(), 5555)]);
    nothing_saved(&w);
}

#[test]
fn fetch_and_chain_errors_come_back_as_one_line() {
    let w = wizard();
    let reader = FakeReader::new(vec![Err(PeerCertError::Refused)]);
    assert_eq!(
        w.model.softether_inspect(&input(), &reader),
        Err(SoftEtherError::Message { message: PeerCertError::Refused.message() })
    );
    // A single certificate that is not self-signed: the server did not send its CA.
    let reader = FakeReader::new(vec![Ok(certs(CHAIN)[..1].to_vec())]);
    let Err(SoftEtherError::Message { message }) = w.model.softether_inspect(&input(), &reader) else { panic!() };
    assert!(message.starts_with("The server did not send its CA certificate"), "{message}");
    nothing_saved(&w);
}

#[test]
fn create_saves_an_openvpn_connection_with_user_at_hub_and_selects_it() {
    let w = wizard();
    let approved = certs(SELF_SIGNED)[0].sha256.clone();
    let reader = FakeReader::new(vec![Ok(certs(SELF_SIGNED))]);
    let id = w.model.softether_create(&input(), &approved.to_lowercase(), &reader).unwrap();
    assert_eq!(reader.calls(), [("vpn.example.com".to_string(), 5555)]);
    let saved = w.fx.store.list().unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!((saved[0].id, saved[0].name.as_str(), saved[0].kind), (id, "Office", VPNKind::Openvpn));
    let expected = openvpn_config(
        &input().validate().unwrap(),
        &ApprovedChain::from_chain(&certs(SELF_SIGNED), "vpn.example.com").unwrap(),
    );
    assert_eq!(w.fx.store.load_config(&id).unwrap(), expected);
    assert_eq!(w.fx.secrets.get(&id, SecretField::Username).as_deref(), Some("alice@SALES"));
    assert_eq!(w.fx.secrets.get(&id, SecretField::Password).as_deref(), Some("pw"));
    assert_eq!(w.model.selected(), Some(uuid_string(&id)));
}

#[test]
fn an_empty_name_is_the_host_and_an_empty_password_is_not_stored() {
    let w = wizard();
    let approved = certs(SELF_SIGNED)[0].sha256.clone();
    let reader = FakeReader::new(vec![Ok(certs(SELF_SIGNED))]);
    let unnamed = SoftEtherInput { name: String::new(), password: String::new(), ..input() };
    let id = w.model.softether_create(&unnamed, &approved, &reader).unwrap();
    assert_eq!(w.fx.store.list().unwrap()[0].name, "vpn.example.com");
    assert_eq!(w.fx.secrets.get(&id, SecretField::Password), None);
    assert_eq!(w.fx.secrets.writes(), [(id, SecretField::Username)]);
}

#[test]
fn create_refuses_a_certificate_that_changed_since_the_approval() {
    let w = wizard();
    let approved = certs(SELF_SIGNED)[0].sha256.clone();
    let other = &certs(SAN_ONLY)[0];
    let reader = FakeReader::new(vec![Ok(certs(SAN_ONLY))]);
    let Err(SoftEtherError::Changed { view, message }) = w.model.softether_create(&input(), &approved, &reader) else {
        panic!()
    };
    assert_eq!(view.sha256, other.sha256);
    assert_eq!(message, "The server's certificate changed since you checked it. Check the new one.");
    nothing_saved(&w);
    assert_eq!(w.model.selected(), None);
}

#[test]
fn a_gated_openvpn_refuses_before_reading_anything() {
    let w = wizard();
    w.model.set_kind_gate(Box::new(|kind| (kind == VPNKind::Openvpn).then(|| "OpenVPN is missing.".to_string())));
    let reader = FakeReader::new(vec![Ok(certs(SELF_SIGNED))]);
    let expected = SoftEtherError::Message { message: "OpenVPN is missing.".into() };
    assert_eq!(w.model.softether_inspect(&input(), &reader).err(), Some(expected.clone()));
    assert_eq!(w.model.softether_create(&input(), "AA", &reader).err(), Some(expected));
    assert!(reader.calls().is_empty());
    nothing_saved(&w);
}

#[test]
fn the_errors_reach_the_ui_as_tagged_json() {
    let invalid = SoftEtherError::Invalid {
        fields: vec![macvpn_core::softether::FieldError { field: Field::Hub, message: "m".into() }],
    };
    assert_eq!(
        serde_json::to_value(&invalid).unwrap(),
        serde_json::json!({"type": "invalid", "fields": [{"field": "hub", "message": "m"}]})
    );
    assert_eq!(
        serde_json::to_value(SoftEtherError::text("x")).unwrap(),
        serde_json::json!({"type": "message", "message": "x"})
    );
    let view = CertApprovalView {
        subject: "s".into(),
        issuer: "i".into(),
        not_before: 1,
        not_after: 2,
        sha256: "AA".into(),
        warnings: vec![],
    };
    assert_eq!(
        serde_json::to_value(SoftEtherError::Changed { view: Box::new(view), message: "c".into() }).unwrap(),
        serde_json::json!({"type": "changed", "message": "c", "view": {
            "subject": "s", "issuer": "i", "notBefore": 1, "notAfter": 2, "sha256": "AA", "warnings": []
        }})
    );
}

#[test]
fn a_failed_secret_write_removes_the_connection_again() {
    let w = wizard_with(|_| None, |fx| Some(Arc::new(FailingPassword(fx.secrets.clone()))));
    let approved = certs(SELF_SIGNED)[0].sha256.clone();
    let reader = FakeReader::new(vec![Ok(certs(SELF_SIGNED))]);
    assert_eq!(
        w.model.softether_create(&input(), &approved, &reader),
        Err(SoftEtherError::text("The user name and password could not be saved, so the connection was not created."))
    );
    assert!(w.fx.store.list().unwrap().is_empty());
    // The user name had been stored: it is gone with the connection.
    let [(id, SecretField::Username)] = w.fx.secrets.writes()[..] else { panic!("{:?}", w.fx.secrets.writes()) };
    assert_eq!(w.fx.secrets.count(&id), 0);
    assert_eq!(w.model.selected(), None);
}

#[test]
fn a_failed_save_writes_no_secret_and_selects_nothing() {
    let w = wizard_with(|fx| Some(Arc::new(FailingSave(fx.store.clone()))), |_| None);
    let approved = certs(SELF_SIGNED)[0].sha256.clone();
    let reader = FakeReader::new(vec![Ok(certs(SELF_SIGNED))]);
    assert_eq!(w.model.softether_create(&input(), &approved, &reader), Err(SoftEtherError::text("disk full")));
    nothing_saved(&w);
    assert_eq!(w.model.selected(), None);
}

#[test]
fn a_locked_vault_refuses_before_reading_anything() {
    let w = wizard();
    w.manager.enter_locked();
    let reader = FakeReader::new(vec![Ok(certs(SELF_SIGNED))]);
    let Err(SoftEtherError::Message { .. }) = w.model.softether_inspect(&input(), &reader) else { panic!() };
    let Err(SoftEtherError::Message { .. }) = w.model.softether_create(&input(), "AA", &reader) else { panic!() };
    assert!(reader.calls().is_empty());
    nothing_saved(&w);
}

#[test]
fn fingerprints_compare_without_case_spaces_or_colons() {
    assert!(softether_wizard::same_fingerprint("AB:CD:EF", "abcdef"));
    assert!(softether_wizard::same_fingerprint(" ab:cd:ef ", "AB CD EF"));
    assert!(!softether_wizard::same_fingerprint("AB:CD:EF", "AB:CD:EE"));
    assert!(!softether_wizard::same_fingerprint("AB:CD:EF", "AB:CD"));
    assert!(!softether_wizard::same_fingerprint("", ""));
}
```

and in `crates/app-core/tests/vault_stores.rs`: `each_store_round_trips_while_unlocked` asserts `f.secrets.try_set("again", &c.id, SecretField::Password) == Ok(())` (and reads `again` back); `each_store_fails_as_specified_while_locked` asserts it is `Err("the vault is locked")`.

- [ ] **Step 2: Run it** — `cargo test -p macvpn-app-core --test softether_wizard` → fails to compile (`unresolved import macvpn_app_core::softether_wizard`, `try_set` not a member of `SecretWriter`).

- [ ] **Step 3: Implement**

`crates/app-core/src/softether_wizard.rs`:

```rust
//! **New → SoftEther…** (spec `2026-12-15-softether-wizard-design.md`): the step between the form and the
//! approval. [`inspect`] checks the form (before any network access), reads the server's chain through the
//! platform's [`PeerCertificates`] and summarises the leaf; `ConnectionsModel::softether_inspect` /
//! `softether_create` run it and, for create, save the connection.

use macvpn_core::l10n;
use macvpn_core::softether::{self, ApprovedChain, FieldError, SoftEtherInput, ValidInput};
use macvpn_platform_api::curl::peer::PeerCertificates;
use serde::Serialize;

/// The approval step: the server certificate's facts (validity in Unix seconds) and the warnings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertApprovalView {
    /// The leaf's subject (`CN=…, O=…`).
    pub subject: String,
    /// The leaf's issuer.
    pub issuer: String,
    /// Valid from (Unix seconds).
    pub not_before: i64,
    /// Valid until (Unix seconds).
    pub not_after: i64,
    /// Upper-case colon hex: what the user compares and approves.
    pub sha256: String,
    /// What the user should know before approving (self-signed, another name, expired), in the UI language.
    pub warnings: Vec<String>,
}

/// Why a step did not go on (JSON `{"type": "invalid" | "message" | "changed", …}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum SoftEtherError {
    /// Fields that are not right (shown under each field; nothing was read).
    Invalid {
        /// One entry per wrong field, in the form's order.
        fields: Vec<FieldError>,
    },
    /// One line above the buttons: a read error, a missing CA, the vault locked, OpenVPN missing, a save error.
    Message {
        /// The localized line.
        message: String,
    },
    /// The certificate is not the approved one any more: the approval again, with the new certificate.
    Changed {
        /// The certificate the server presents now (boxed: keeps the error small).
        view: Box<CertApprovalView>,
        /// The localized "changed" line.
        message: String,
    },
}

impl SoftEtherError {
    /// [`SoftEtherError::Message`].
    pub fn text(message: impl Into<String>) -> SoftEtherError {
        SoftEtherError::Message { message: message.into() }
    }
}

/// A checked form with the chain it was read with.
#[derive(Debug, Clone)]
pub struct Inspected {
    /// The checked form.
    pub input: ValidInput,
    /// The leaf and the certificate to pin.
    pub chain: ApprovedChain,
    /// What the approval step shows.
    pub view: CertApprovalView,
}

/// The form checked, the chain read (one request) and summarised at `now` (Unix seconds).
pub fn inspect(input: &SoftEtherInput, reader: &dyn PeerCertificates, now: i64) -> Result<Inspected, SoftEtherError> {
    let input = input.validate().map_err(|fields| SoftEtherError::Invalid { fields })?;
    let certificates =
        reader.peer_certificates(&input.host, input.port).map_err(|e| SoftEtherError::text(e.message()))?;
    let chain = ApprovedChain::from_chain(&certificates, &input.host).map_err(|e| SoftEtherError::text(e.message()))?;
    let view = approval_view(&chain, &input.host, now);
    Ok(Inspected { input, chain, view })
}

/// The approval view of a chain for `host` at `now`.
pub fn approval_view(chain: &ApprovedChain, host: &str, now: i64) -> CertApprovalView {
    let leaf = &chain.leaf;
    CertApprovalView {
        subject: leaf.subject.clone(),
        issuer: leaf.issuer.clone(),
        not_before: leaf.not_before,
        not_after: leaf.not_after,
        sha256: leaf.sha256.clone(),
        warnings: softether::approval_warnings(chain, host, now),
    }
}

/// Two hex fingerprints are the same: case, white space and colons ignored; an empty one matches nothing.
pub fn same_fingerprint(a: &str, b: &str) -> bool {
    hex_digits(a).next().is_some() && hex_digits(a).eq(hex_digits(b))
}

/// The upper-case characters of a fingerprint without colons and white space.
fn hex_digits(fingerprint: &str) -> impl Iterator<Item = char> + '_ {
    fingerprint.chars().filter(|c| *c != ':' && !c.is_whitespace()).map(|c| c.to_ascii_uppercase())
}

/// The line shown with [`SoftEtherError::Changed`].
pub fn changed_message() -> String {
    l10n::tr("The server's certificate changed since you checked it. Check the new one.", &[])
}

/// A user name or password the vault did not store: the new connection was removed again.
pub fn secrets_not_saved_message() -> String {
    l10n::tr("The user name and password could not be saved, so the connection was not created.", &[])
}

/// A generated config the validator refuses (never expected: the directives are all safe).
pub fn invalid_config_message() -> String {
    l10n::tr("The generated configuration is not valid. Please report this.", &[])
}
```

`crates/app-core/src/deps.rs` — in `trait SecretWriter`, after `fn set`:

```rust
    /// [`Self::set`] for a caller that must know whether the value was stored (the SoftEther wizard rolls the new
    /// connection back otherwise). `Err`: the reason, in English for the log (never the value). The default is
    /// [`Self::set`], for writers that cannot fail.
    fn try_set(&self, value: &str, id: &Uuid, field: SecretField) -> Result<(), String> {
        self.set(value, id, field);
        Ok(())
    }
```

`crates/app-core/src/vault_stores.rs` — `VaultSecrets::write` keeps logging but is built on a `try_write` that also returns the reason, and `impl SecretWriter for VaultSecrets` gets `try_set`:

```rust
    fn write(&self, what: &str, f: impl FnOnce(&mut Vault) -> Result<(), VaultError>) {
        // The failure is logged by `try_write`; these callers go on without the value.
        let _ = self.try_write(what, f);
    }

    /// [`Self::write`] that also returns the logged reason (English, never the value).
    fn try_write(&self, what: &str, f: impl FnOnce(&mut Vault) -> Result<(), VaultError>) -> Result<(), String> {
        let reason = if legacy_mode(&self.vault) {
            "the old storage is read-only until the migration succeeds"
        } else {
            match self.vault.with(f) {
                Ok(()) => return Ok(()),
                Err(VaultError::Locked) => "the vault is locked",
                Err(VaultError::NewerSchema { .. }) => "the vault was saved by a newer MacVPN",
                Err(VaultError::Constraint(_)) => "the value was refused",
                Err(VaultError::LinkedToCredential) => "the item uses a shared credential",
                Err(VaultError::CatalogManaged) => "a team catalog provides it",
                Err(_) => "vault error",
            }
        };
        self.vault.log(&format!("{what} not saved: {reason}"));
        Err(reason.to_string())
    }

    /// [`Self::set`], with the logged reason when nothing was stored.
    fn try_set(&self, value: &str, id: &Uuid, field: SecretField) -> Result<(), String> {
        let item = uuid_string(id);
        self.try_write("a secret was", |v| v.set_item_secret(&item, field, value))
    }
```

`crates/app-core/src/connections.rs` — imports (next to the existing ones):

```rust
use crate::softether_wizard::{self, CertApprovalView, SoftEtherError};
use macvpn_core::softether::{self as softether_core, SoftEtherInput};
use macvpn_core::validators::OpenVPNValidator;
use macvpn_platform_api::curl::peer::PeerCertificates;
```

and after `pub fn create(…)` (inside `impl ConnectionsModel`, in `// MARK: - Create, import, delete`):

```rust
    /// **Next** of **New → SoftEther…**: the form checked, the server's chain read through `reader` and summarised.
    /// Nothing is saved. Refused while the vault is locked or OpenVPN connections cannot be added (the kind gate).
    pub fn softether_inspect(
        &self,
        input: &SoftEtherInput,
        reader: &dyn PeerCertificates,
    ) -> Result<CertApprovalView, SoftEtherError> {
        self.softether_allowed()?;
        Ok(softether_wizard::inspect(input, reader, self.now_unix())?.view)
    }

    /// **Trust and Create**: the chain read again; refused with the new certificate when its leaf is not the
    /// approved one (`approved_sha256`, colon hex). Else the OpenVPN config is saved with `user@HUB` and the
    /// password (an empty one is not stored: asked when connecting), and the connection is selected (its editor
    /// opens). Nothing is saved on any error.
    pub fn softether_create(
        &self,
        input: &SoftEtherInput,
        approved_sha256: &str,
        reader: &dyn PeerCertificates,
    ) -> Result<Uuid, SoftEtherError> {
        self.softether_allowed()?;
        let inspected = softether_wizard::inspect(input, reader, self.now_unix())?;
        if !softether_wizard::same_fingerprint(&inspected.view.sha256, approved_sha256) {
            return Err(SoftEtherError::Changed {
                view: Box::new(inspected.view),
                message: softether_wizard::changed_message(),
            });
        }
        let config = softether_core::openvpn_config(&inspected.input, &inspected.chain);
        if !OpenVPNValidator.validate_text(&config).is_empty() {
            return Err(SoftEtherError::text(softether_wizard::invalid_config_message()));
        }
        let input = inspected.input;
        let user = softether_core::vpn_user_name(&input.user, &input.hub);
        let c = Connection::new(input.name, VPNKind::Openvpn);
        self.deps.store.save(&c, Some(&config)).map_err(|e| SoftEtherError::text(e.to_string()))?;
        let writer = &self.deps.secret_writer;
        let stored = writer.try_set(&user, &c.id, SecretField::Username).and_then(|()| {
            if input.password.is_empty() {
                Ok(())
            } else {
                writer.try_set(&input.password, &c.id, SecretField::Password)
            }
        });
        if stored.is_err() {
            // Nothing stays of a connection that could not get its sign-in (the reason is logged by the writer).
            writer.delete_all(&c.id);
            // Best effort: a failed delete leaves only the config, without secrets, which the user can delete.
            let _ = self.deps.store.delete(&c.id);
            return Err(SoftEtherError::text(softether_wizard::secrets_not_saved_message()));
        }
        self.deps.manager.reload();
        self.select(Some(uuid_string(&c.id)));
        Ok(c.id)
    }

    /// The vault is open and OpenVPN connections can be added.
    fn softether_allowed(&self) -> Result<(), SoftEtherError> {
        self.unlocked().map_err(SoftEtherError::text)?;
        match self.unavailable(VPNKind::Openvpn) {
            Some(reason) => Err(SoftEtherError::text(reason)),
            None => Ok(()),
        }
    }

    /// The editors' clock, in Unix seconds.
    fn now_unix(&self) -> i64 {
        self.deps.clock.now().time_interval_since_1970() as i64
    }
```

Add to `strings.json`:

```json
    "The server's certificate changed since you checked it. Check the new one.": {
      "hu": "A szerver tanúsítványa megváltozott, mióta ellenőrizted. Nézd meg az újat.",
      "scope": "app"
    },
    "The generated configuration is not valid. Please report this.": {
      "hu": "A létrehozott konfiguráció nem érvényes. Kérlek, jelezd a hibát.",
      "scope": "app"
    },
    "The user name and password could not be saved, so the connection was not created.": {
      "hu": "A felhasználónevet és a jelszót nem sikerült menteni, ezért a kapcsolat nem jött létre.",
      "scope": "app"
    }
```

- [ ] **Step 4: Run** — `cargo test -p macvpn-app-core --test softether_wizard` → 12 passed; `cargo test -p macvpn-app-core --test vault_stores --test connections_window --test credential_prompt --test native_secrets --test live_list --test l10n_coverage` → pass; `cargo clippy -p macvpn-app-core --all-targets -- -D warnings`; `scripts/check-l10n.sh`.

- [ ] **Step 5: Commit**

```bash
git add crates/app-core/src/softether_wizard.rs crates/app-core/src/lib.rs crates/app-core/src/connections.rs crates/app-core/src/deps.rs crates/app-core/src/vault_stores.rs crates/app-core/tests/softether_wizard.rs crates/app-core/tests/vault_stores.rs crates/core/l10n/strings.json
git commit -m "app-core: SoftEther wizard inspect and create" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 7: Tauri commands and the UI's API

**Files:**
- Modify: `app/src-tauri/src/manage.rs` (imports at the top; commands after `create_connection` ~276-281)
- Modify: `app/src-tauri/src/main.rs` (`generate_handler!`, after `manage::create_connection,` ~710)
- Modify: `app/src-tauri/build.rs` (`COMMANDS`, after `"create_connection",` ~43)
- Modify: `app/src-tauri/capabilities/manage.json` (after `"allow-create-connection",` ~36)
- Create (generated by the build): `app/src-tauri/permissions/autogenerated/softether_inspect.toml`, `softether_create.toml`
- Modify: `app/ui/src/lib/api.ts` (types after `CaConfirmView` ~493-500; calls after `createConnection` ~760)
- Modify: `app/README.md` (the Connections window's command list names the two commands)
- Test: `app/src-tauri/src/commands.rs` (`capabilities_grant_exactly_the_commands`, existing)

- [ ] **Step 1: The failing test** — the existing capability test is the contract. Add only the build-list entries first:

`app/src-tauri/build.rs`, after `"create_connection",`:

```rust
    "softether_inspect",
    "softether_create",
```

- [ ] **Step 2: Run it** — `cargo test -p macvpn-app --bin macvpn-app capabilities_grant_exactly_the_commands` → FAIL (the build list names `allow-softether-inspect` / `allow-softether-create`, which neither a capability nor `generate_handler!` has).

- [ ] **Step 3: Implement**

`app/src-tauri/capabilities/manage.json`, after `"allow-create-connection",`:

```json
    "allow-softether-inspect",
    "allow-softether-create",
```

`app/src-tauri/src/manage.rs` — imports:

```rust
use macvpn_app_core::softether_wizard::{CertApprovalView, SoftEtherError};
use macvpn_core::softether::SoftEtherInput;
```

after `create_connection`:

```rust
/// **Next** of **New → SoftEther…**: the form checked per field, the server's certificate read (one curl run, at
/// most 15 s, off the UI thread) and summarised for the approval. Nothing is saved.
#[tauri::command]
pub async fn softether_inspect(
    window: Window,
    state: Shared<'_>,
    input: SoftEtherInput,
) -> Result<CertApprovalView, SoftEtherError> {
    crate::guard::only(&window, "softether_inspect", MANAGE_WINDOW).map_err(SoftEtherError::text)?;
    let shared = state.inner().clone();
    let reader = crate::platform::get().peer_certificate_reader();
    blocking(move || shared.connections.softether_inspect(&input, reader.as_ref()))
        .await
        .map_err(SoftEtherError::text)?
}

/// The longest fingerprint text accepted (SHA-256 colon hex is 95 characters).
const MAX_FINGERPRINT_BYTES: usize = 128;
const _: () = assert!(MAX_FINGERPRINT_BYTES >= 95);

/// The approved fingerprint as sent, or the guard's refusal when it is longer than any fingerprint (only a tampered
/// call sends one: the UI passes back what `softether_inspect` returned).
fn approved_fingerprint(sha256: String) -> Result<String, SoftEtherError> {
    if sha256.len() > MAX_FINGERPRINT_BYTES { Err(SoftEtherError::text(crate::guard::REFUSED)) } else { Ok(sha256) }
}

/// **Trust and Create**: the certificate read again and compared with the approved fingerprint; the OpenVPN
/// connection saved with its user name and password and selected. A changed certificate comes back for a new
/// approval.
#[tauri::command]
pub async fn softether_create(
    window: Window,
    state: Shared<'_>,
    input: SoftEtherInput,
    approved_sha256: String,
) -> Result<(), SoftEtherError> {
    crate::guard::only(&window, "softether_create", MANAGE_WINDOW).map_err(SoftEtherError::text)?;
    let approved_sha256 = approved_fingerprint(approved_sha256)?;
    let shared = state.inner().clone();
    let reader = crate::platform::get().peer_certificate_reader();
    blocking(move || shared.connections.softether_create(&input, &approved_sha256, reader.as_ref()).map(|_| ()))
        .await
        .map_err(SoftEtherError::text)?
}
```

Add a unit test in `manage.rs`'s `mod tests`:

```rust
    #[test]
    fn the_softether_form_is_strict_json() {
        let ok = r#"{"name":"","host":"vpn.example.com","port":5555,"hub":"SALES","user":"alice","password":""}"#;
        assert!(serde_json::from_str::<SoftEtherInput>(ok).is_ok());
        let extra = r#"{"name":"","host":"vpn.example.com","port":5555,"hub":"SALES","user":"alice","password":"","path":"/"}"#;
        assert!(serde_json::from_str::<SoftEtherInput>(extra).is_err());
    }

    #[test]
    fn an_oversized_fingerprint_is_refused_as_a_tampered_call() {
        let sha256 = "AB:".repeat(31) + "CD";
        assert_eq!(approved_fingerprint(sha256.clone()), Ok(sha256));
        assert_eq!(approved_fingerprint("A".repeat(MAX_FINGERPRINT_BYTES)).map(|f| f.len()), Ok(MAX_FINGERPRINT_BYTES));
        assert_eq!(
            approved_fingerprint("A".repeat(MAX_FINGERPRINT_BYTES + 1)),
            Err(SoftEtherError::text(crate::guard::REFUSED))
        );
    }
```

`app/src-tauri/src/main.rs`, after `manage::create_connection,`:

```rust
            manage::softether_inspect,
            manage::softether_create,
```

`app/ui/src/lib/api.ts` — after `CaConfirmView`:

```ts
/// **New → SoftEther…**: the form as the backend checks it (core `softether::SoftEtherInput`).
export interface SoftEtherInput {
  /// Empty: the host.
  name: string;
  host: string;
  port: number;
  hub: string;
  /// Without @HUB.
  user: string;
  /// Empty: asked when connecting.
  password: string;
}

export type SoftEtherFieldName = 'name' | 'host' | 'port' | 'hub' | 'user' | 'password';

/// The approval step: the server certificate (validity in Unix seconds, SHA-256 as upper-case colon hex) and the
/// warnings (already in the UI language).
export interface CertApprovalView {
  subject: string;
  issuer: string;
  notBefore: number;
  notAfter: number;
  sha256: string;
  warnings: string[];
}

/// Why a wizard step did not go on (app-core `SoftEtherError`).
export type SoftEtherError =
  | { type: 'invalid'; fields: { field: SoftEtherFieldName; message: string }[] }
  | { type: 'message'; message: string }
  | { type: 'changed'; view: CertApprovalView; message: string };
```

after `createConnection: …,`:

```ts
  /// **Next** of the SoftEther wizard: rejects with a `SoftEtherError`.
  softetherInspect: (input: SoftEtherInput) => invoke<CertApprovalView>('softether_inspect', { input }),
  /// **Trust and Create**: the connection is saved and selected; rejects with a `SoftEtherError`.
  softetherCreate: (input: SoftEtherInput, approvedSha256: string) =>
    invoke<void>('softether_create', { input, approvedSha256 }),
```

- [ ] **Step 4: Run** — `cargo build -p macvpn-app` (regenerates `permissions/autogenerated/softether_*.toml`); `cargo test -p macvpn-app --bin macvpn-app -- capabilities_grant_exactly_the_commands the_softether_form_is_strict_json an_oversized_fingerprint_is_refused_as_a_tampered_call` → 3 passed; `cd app/ui && npm run check` → 0 errors; `cargo clippy -p macvpn-app --all-targets -- -D warnings`.

- [ ] **Step 5: Commit**

```bash
git add app/src-tauri/build.rs app/src-tauri/capabilities/manage.json app/src-tauri/permissions/autogenerated/softether_inspect.toml app/src-tauri/permissions/autogenerated/softether_create.toml app/src-tauri/src/manage.rs app/src-tauri/src/main.rs app/ui/src/lib/api.ts app/README.md docs/superpowers/plans/2026-12-15-softether-wizard.md
git commit -m "app: softether_inspect and softether_create commands" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 8: UI logic module `softether.ts`

**Files:**
- Create: `app/ui/src/lib/manage/softether.ts`
- Modify: `crates/core/l10n/strings.json` (new UI keys; drop `only` from three existing keys ~7280-7300)
- Test: `app/ui/src/lib/manage/softether.test.ts`

- [ ] **Step 1: Write the failing test** — `app/ui/src/lib/manage/softether.test.ts`:

```ts
// node --test: the SoftEther wizard's form rules (the same as core `softether::SoftEtherInput::validate`), the
// backend-error mapping, the approval text and when the New menu offers the wizard.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { Choice, Kind } from '../api';
import {
  approvalMessage,
  emptyForm,
  fieldErrorsOf,
  softEtherOffered,
  toInput,
  validHost,
  validateForm,
  wizardError,
  type SoftEtherForm,
} from './softether.ts';

const tr = (key: string, ...args: (string | number)[]) => (args.length ? `<${key}|${args.join('|')}>` : `<${key}>`);
const good: SoftEtherForm = { name: 'Office', host: 'vpn.example.com', port: '5555', hub: 'SALES', user: 'alice', password: 'pw' };

test('hosts follow the backend rule', () => {
  const longest = Array(127).fill('a').join('.');
  for (const h of ['vpn.example.com', 'VPN.Example.COM', 'localhost', 'a-b.example', 'xn--bcher-kva.example', '192.0.2.10', '2001:db8::1', '::1', longest]) {
    assert.ok(validHost(h), h);
  }
  for (const h of [
    '',
    'https://vpn.example.com',
    'vpn.example.com/path',
    'vpn example.com',
    ' vpn.example.com',
    'vpn.example.com:5555',
    '-vpn.example.com',
    'vpn-.example.com',
    'vpn..example.com',
    'vpn.example.com.',
    'user@vpn.example.com',
    '1.2.3',
    '192.0.2.256',
    '[2001:db8::1]',
    'fe80::1%en0',
    'bücher.example',
    Array(128).fill('a').join('.'),
    'a'.repeat(64),
    '0x7f.0.0.1',
    '0x7F000001',
    '127.1',
  ]) {
    assert.ok(!validHost(h), h);
  }
  for (const h of ['0xcafe.example.com', 'vpn.0xc0.example.com', '0x.example.com', `${'a'.repeat(63)}.example.com`]) {
    assert.ok(validHost(h), h);
  }
});

test('IPv6 literals follow Rust `Ipv6Addr::from_str`', () => {
  // Each case checked against Rust's parser: embedded IPv4 only at the end and without leading zeros, at most 8 groups.
  for (const h of ['::1.2.3.4', '1::2:3:4:5:6:7', '::1:2:3:4:5:6:7', '1:2:3:4:5:6:7::', '1:2:3:4:5:6:1.2.3.4', '::ffff:255.255.255.255', '2001:DB8::A']) {
    assert.ok(validHost(h), h);
  }
  for (const h of [
    '::ffff:01.2.3.4',
    '::ffff:1.2.3.04',
    ':::',
    '1:2:3:4:5:6:7:8:9',
    '1:2:3:4:5:6:7:1.2.3.4',
    '1:2:3:4:5:6::1.2.3.4',
    '1:2:3:4:5:6:7::8',
    '::1.2.3',
    '::1.2.3.4.5',
    '::256.1.1.1',
    '1.2.3.4::',
    '::00001',
    ':1::2',
    '1::2:',
    '::ffff:0x1.2.3.4',
  ]) {
    assert.ok(!validHost(h), h);
  }
});

test('a good form has no errors and becomes the backend input', () => {
  assert.deepEqual(validateForm(good, tr), {});
  assert.deepEqual(toInput(good), { name: 'Office', host: 'vpn.example.com', port: 5555, hub: 'SALES', user: 'alice', password: 'pw' });
  assert.deepEqual(emptyForm(), { name: '', host: '', port: '5555', hub: '', user: '', password: '' });
  assert.deepEqual(validateForm({ ...good, name: '', password: '', user: 'Alice Smith', hub: 'Értékesítés' }, tr), {});
});

test('every field is checked with the backend texts', () => {
  const errors = validateForm(
    { name: 'x'.repeat(256), host: 'https://vpn.example.com', port: '70000', hub: 'SA LES', user: 'alice@SALES', password: 'p'.repeat(256) },
    tr,
  );
  assert.deepEqual(errors, {
    name: '<The name is too long or contains a control character.>',
    host: '<Enter the host name or IP address of the server (no https://, path or spaces).>',
    port: '<The port must be a number from 1 to 65535.>',
    hub: '<Enter the HUB name: no @ and no spaces, at most 255 characters.>',
    user: '<Enter the user name without @HUB and without spaces at the start or end.>',
    password: '<The password is too long or contains a control character.>',
  });
  assert.deepEqual(validateForm({ ...good, host: ' vpn.example.com ' }, tr), {});
  for (const password of ['p'.repeat(255), `${'é'.repeat(127)}a`]) assert.equal(validateForm({ ...good, password }, tr).password, undefined);
  for (const password of ['p'.repeat(256), `${'é'.repeat(127)}aa`, 'pass\nword', 'pw\u2028']) {
    assert.ok(validateForm({ ...good, password }, tr).password, JSON.stringify(password));
  }
  assert.deepEqual(validateForm({ ...good, user: 'u'.repeat(127), hub: 'h'.repeat(127) }, tr), {});
  assert.deepEqual(validateForm({ ...good, user: 'u'.repeat(128), hub: 'h'.repeat(127) }, tr), {
    user: '<The user name and the HUB name together are too long (user@HUB: at most 255 bytes).>',
  });
  for (const port of ['0', '', '1.5', '-1', ' 5555', '65536']) assert.ok(validateForm({ ...good, port }, tr).port, port);
  for (const port of ['1', '443', '65535']) assert.equal(validateForm({ ...good, port }, tr).port, undefined, port);
  for (const user of ['', ' alice', 'alice ', 'a\u0001']) assert.ok(validateForm({ ...good, user }, tr).user, JSON.stringify(user));
  for (const hub of ['', 'SALES@x', '\tSALES', 'h'.repeat(256)]) assert.ok(validateForm({ ...good, hub }, tr).hub, hub);
});

test('backend errors map to the form', () => {
  assert.deepEqual(fieldErrorsOf([{ field: 'hub', message: 'm' }, { field: 'port', message: 'p' }]), { hub: 'm', port: 'p' });
  const view = { subject: 's', issuer: 'i', notBefore: 0, notAfter: 1, sha256: 'AA', warnings: [] };
  assert.deepEqual(wizardError({ type: 'changed', view, message: 'c' }), { type: 'changed', view, message: 'c' });
  assert.deepEqual(wizardError({ type: 'invalid', fields: [] }), { type: 'invalid', fields: [] });
  assert.deepEqual(wizardError('refused by the window guard'), { type: 'message', message: 'refused by the window guard' });
  assert.deepEqual(wizardError({ type: 'other' }), { type: 'message', message: '[object Object]' });
  // A malformed rejection is never taken for a field list or an approval view.
  for (const malformed of [
    { type: 'invalid' },
    { type: 'invalid', fields: 'host' },
    { type: 'changed', message: 'c' },
    { type: 'changed', view: null, message: 'c' },
    { type: 'changed', view: 'v', message: 'c' },
    { type: 'message', message: 5 },
  ]) {
    assert.deepEqual(wizardError(malformed), { type: 'message', message: '[object Object]' }, JSON.stringify(malformed));
  }
  assert.deepEqual(wizardError({ type: 'message', message: 'm' }), { type: 'message', message: 'm' });

test('the approval text lists subject, issuer, validity and fingerprint', () => {
  const view = { subject: 'CN=vpn.example.com', issuer: 'CN=vpn.example.com', notBefore: 1700000000, notAfter: 2000000000, sha256: 'AB:CD', warnings: ['w'] };
  assert.equal(
    approvalMessage(view, 'en', tr),
    [
      '<Subject: %@|CN=vpn.example.com>',
      '<Issuer: %@|CN=vpn.example.com>',
      '<Valid from %@ to %@|Nov 14, 2023|May 18, 2033>',
      '<SHA-256 fingerprint: %@|AB:CD>',
    ].join('\n'),
  );
});

test('the New menu offers the wizard only while OpenVPN connections can be added', () => {
  const kinds = (values: Kind[]): Choice<Kind>[] => values.map((value) => ({ value, title: value }));
  assert.ok(softEtherOffered(kinds(['openvpn', 'wireguard'])));
  assert.ok(!softEtherOffered(kinds(['wireguard', 'sstp'])));
  assert.ok(!softEtherOffered([]));
});

test('white space and the length are counted as the backend does', () => {
  // Rust `str::trim` / `char::is_whitespace` (Unicode White_Space): U+FEFF is not white space, U+00A0 is.
  assert.equal(validateForm({ ...good, host: '\ufeffvpn.example.com' }, tr).host !== undefined, true);
  assert.deepEqual(validateForm({ ...good, host: '\u00a0vpn.example.com\u3000', name: '\u2003Office ' }, tr), {});
  assert.deepEqual(validateForm({ ...good, user: 'alice\ufeff', hub: 'SA\ufeffLES' }, tr), {});
  for (const user of ['\u00a0alice', 'alice\u3000']) assert.ok(validateForm({ ...good, user }, tr).user, JSON.stringify(user));
  for (const hub of ['SA\u00a0LES', 'SA\u2003LES']) assert.ok(validateForm({ ...good, hub }, tr).hub, JSON.stringify(hub));
  // The name's limit is in characters (code points), the host's in bytes.
  assert.deepEqual(validateForm({ ...good, name: '😀'.repeat(255) }, tr), {});
  assert.ok(validateForm({ ...good, name: '😀'.repeat(256) }, tr).name);
  assert.ok(!validHost(`${'é'.repeat(200)}`));
});
```

- [ ] **Step 2: Run it** — `cd app/ui && node --test src/lib/manage/softether.test.ts` → fails: `Cannot find module …/softether.ts`.

- [ ] **Step 3: Implement** — `app/ui/src/lib/manage/softether.ts`:

```ts
// The SoftEther wizard's logic without Svelte (spec 2026-12-15-softether-wizard-design.md): the form model, the
// field rules (the same as core `softether::SoftEtherInput::validate`, so most mistakes show before the backend is
// asked; the backend checks again and its field errors map back with `fieldErrorsOf`), the approval text, and when
// the New menu offers the wizard (OpenVPN connections can be added).
import type { CertApprovalView, Choice, Kind, SoftEtherError, SoftEtherFieldName, SoftEtherInput } from '../api';
import { caDate, type Tr } from './ras.ts';

/// SoftEther's default listener port.
export const DEFAULT_PORT = 5555;
/// The longest name, HUB and user name (characters).
const MAX_TEXT_CHARS = 255;
/// The longest password and `user@HUB` (UTF-8 bytes): one OpenVPN management value (core `management::MAX_VALUE_BYTES`).
const MAX_VALUE_BYTES = 255;
const MAX_HOST_BYTES = 253;

/// The form as typed (the port as text).
export interface SoftEtherForm {
  name: string;
  host: string;
  port: string;
  hub: string;
  user: string;
  password: string;
}

/// The text under each field that is not right.
export type FieldErrors = Partial<Record<SoftEtherFieldName, string>>;

/// A new wizard's form: everything empty, the port 5555.
export function emptyForm(): SoftEtherForm {
  return { name: '', host: '', port: String(DEFAULT_PORT), hub: '', user: '', password: '' };
}

const LABEL = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const DIGITS = /^\d+$/;
/// A label `inet_aton` reads as a number: decimal, or `0x` and hex digits.
const NUMBER = /^(\d+|0[xX][0-9A-Fa-f]*)$/;
/// C0 and C1 control characters and U+2028 / U+2029 (core `mfa::has_control`, what the management interface refuses).
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;

/// Unicode White_Space (Rust `char::is_whitespace`; JS `\s` adds U+FEFF, which Rust does not count).
const WHITE_SPACE = /\p{White_Space}/u;
const EDGE_WHITE_SPACE = /^\p{White_Space}+|\p{White_Space}+$/gu;

const chars = (text: string) => [...text].length;
const bytes = (text: string) => new TextEncoder().encode(text).length;
/// Rust `str::trim`: Unicode White_Space dropped at both ends (JS `trim()` also drops U+FEFF).
const trimmed = (text: string) => text.replace(EDGE_WHITE_SPACE, '');

/// A DNS name in ASCII (`xn--` for international names) or an IPv4 / IPv6 literal; no scheme, port, path,
/// brackets, zone or spaces; not a name of only decimal / `0x` hex labels (core `softether::valid_host`).
export function validHost(host: string): boolean {
  if (host.length === 0 || bytes(host) > MAX_HOST_BYTES) return false;
  if (IPV4.test(host)) return true;
  if (host.includes(':')) return validIpv6(host);
  const labels = host.split('.');
  if (labels.every((l) => NUMBER.test(l))) return false;
  return labels.every((l) => LABEL.test(l));
}

function validIpv6(host: string): boolean {
  if (!/^[0-9A-Fa-f:.]+$/.test(host)) return false;
  try {
    new URL(`https://[${host}]/`);
    return true;
  } catch {
    return false;
  }
}

/// The fields that are not right, with the backend's texts (empty: the form can go to the backend).
export function validateForm(form: SoftEtherForm, tr: Tr): FieldErrors {
  const errors: FieldErrors = {};
  const name = trimmed(form.name);
  if (chars(name) > MAX_TEXT_CHARS || CONTROL.test(name)) errors.name = tr('The name is too long or contains a control character.');
  if (!validHost(trimmed(form.host))) errors.host = tr('Enter the host name or IP address of the server (no https://, path or spaces).');
  const port = DIGITS.test(form.port) ? Number(form.port) : NaN;
  if (!(port >= 1 && port <= 65535)) errors.port = tr('The port must be a number from 1 to 65535.');
  const hub = form.hub;
  const hubOk = !(hub === '' || chars(hub) > MAX_TEXT_CHARS || hub.includes('@') || WHITE_SPACE.test(hub) || CONTROL.test(hub));
  if (!hubOk) errors.hub = tr('Enter the HUB name: no @ and no spaces, at most 255 characters.');
  const user = form.user;
  if (user === '' || chars(user) > MAX_TEXT_CHARS || user.includes('@') || trimmed(user) !== user || CONTROL.test(user)) {
    errors.user = tr('Enter the user name without @HUB and without spaces at the start or end.');
  } else if (hubOk && bytes(`${user}@${hub}`) > MAX_VALUE_BYTES) {
    errors.user = tr('The user name and the HUB name together are too long (user@HUB: at most 255 bytes).');
  }
  if (bytes(form.password) > MAX_VALUE_BYTES || CONTROL.test(form.password)) {
    errors.password = tr('The password is too long or contains a control character.');
  }
  return errors;
}

/// The form as the backend takes it.
export function toInput(form: SoftEtherForm): SoftEtherInput {
  return { name: form.name, host: form.host, port: Number(form.port), hub: form.hub, user: form.user, password: form.password };
}

/// The backend's field errors as the form shows them.
export function fieldErrorsOf(fields: { field: SoftEtherFieldName; message: string }[]): FieldErrors {
  const errors: FieldErrors = {};
  for (const f of fields) errors[f.field] = f.message;
  return errors;
}

/// A rejected wizard call as a `SoftEtherError`: a plain string (e.g. a refused command) or a malformed value (no
/// field list, no view object, no message text) becomes a message.
export function wizardError(e: unknown): SoftEtherError {
  if (typeof e === 'object' && e !== null) {
    const r = e as { type?: unknown; fields?: unknown; view?: unknown; message?: unknown };
    if (r.type === 'invalid' && Array.isArray(r.fields)) return e as SoftEtherError;
    if (r.type === 'changed' && typeof r.view === 'object' && r.view !== null) return e as SoftEtherError;
    if (r.type === 'message' && typeof r.message === 'string') return e as SoftEtherError;
  }
  return { type: 'message', message: String(e) };
}

/// The approval's text: subject, issuer, validity (dates of the UI language) and the SHA-256 fingerprint.
export function approvalMessage(view: CertApprovalView, language: string, tr: Tr): string {
  return [
    tr('Subject: %@', view.subject),
    tr('Issuer: %@', view.issuer),
    tr('Valid from %@ to %@', caDate(view.notBefore, language), caDate(view.notAfter, language)),
    tr('SHA-256 fingerprint: %@', view.sha256),
  ].join('\n');
}

/// The New menu offers **SoftEther…** while OpenVPN connections can be added (the kind gate lets OpenVPN through).
export function softEtherOffered(kinds: Choice<Kind>[]): boolean {
  return kinds.some((k) => k.value === 'openvpn');
}
```

`crates/core/l10n/strings.json`:
- In `"Subject: %@"`, `"Valid from %@ to %@"`, `"SHA-256 fingerprint: %@"` remove the `"only": ["windows"]` member (and the comma before it): the wizard shows them on every OS.
- Add:

```json
    "Issuer: %@": {
      "hu": "Kiállító: %@",
      "scope": "app"
    }
```

- [ ] **Step 4: Run** — `cd app/ui && node --test src/lib/manage/softether.test.ts` → 8 passed; `node --test src/lib/manage/ras.test.ts src/lib/l10n.test.ts` → pass; `cargo test -p macvpn-core --test l10n` → pass; `cd app/ui && npm run check` → 0 errors.

- [ ] **Step 5: Commit**

```bash
git add app/ui/src/lib/manage/softether.ts app/ui/src/lib/manage/softether.test.ts crates/core/l10n/strings.json docs/superpowers/plans/2026-12-15-softether-wizard.md
git commit -m "ui: SoftEther wizard form rules and approval text" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 9: The wizard modal, the New menu entry and its host

**Files:**
- Create: `app/ui/src/lib/manage/SoftEtherWizard.svelte`
- Modify: `app/ui/src/lib/manage/softether.ts` (`latest()`), `app/ui/src/lib/manage/Modal.svelte` (`active`, per-alert title id, `focusPrimary()`), `app/ui/src/lib/manage/Sidebar.svelte` (props ~19-84; menu ~182-184), `app/ui/src/lib/manage/Manage.svelte` (imports ~19; state ~33; `<Sidebar …>` ~156-180; modals ~232-272), `crates/core/l10n/strings.json`
- Test: `app/ui/src/lib/manage/softether.test.ts`

- [ ] **Step 1: Write the failing test** — add `import { readFileSync } from 'node:fs';` and `latest` (from `./softether.ts`) to the imports at the top of `app/ui/src/lib/manage/softether.test.ts`, then append:

```ts
const source = (name: string) => readFileSync(new URL(`./${name}`, import.meta.url), 'utf8');

test('the Sidebar offers SoftEther… after the kinds, the window hosts the wizard', () => {
  const sidebar = source('Sidebar.svelte');
  const kindsLoop = sidebar.indexOf('{#each kinds as kind (kind.value)}');
  const entry = sidebar.indexOf("{tr('SoftEther…')}");
  assert.ok(kindsLoop > 0 && entry > kindsLoop, 'listed after the kinds');
  assert.ok(entry < sidebar.indexOf("{tr('Import from File…')}"));
  assert.ok(sidebar.includes('{#if softEtherOffered(kinds)}'));
  assert.ok(sidebar.includes('onsoftether();'));
  const manage = source('Manage.svelte');
  assert.ok(manage.includes('onsoftether={() => (softEther = true)}'));
  // The window's own alerts (unsaved changes, questions, notices, reports) stack on top of the wizard, which stays
  // mounted under them (the form survives) but leaves Escape to them.
  const wizardAt = manage.indexOf('<SoftEtherWizard');
  assert.ok(wizardAt > 0 && wizardAt < manage.indexOf('{#if vm?.manage.pending}'), 'the wizard comes before the alerts');
  assert.ok(manage.includes('<SoftEtherWizard {covered} onclose={() => (softEther = false)} />'));
  assert.ok(manage.includes('const covered = $derived(!!(vm?.manage.pending || vm?.manage.question || notice || report));'));
});

test('a covered Modal ignores Escape and every Modal has its own title id', () => {
  const modal = source('Modal.svelte');
  assert.ok(modal.includes('active = true'));
  assert.ok(/function keydown\(event: KeyboardEvent\) \{\s*if \(!active\) return;/.test(modal));
  assert.ok(!modal.includes('id="modal-title"'), 'no fixed id');
  assert.ok(modal.includes('const uid = $props.id();') && modal.includes('const titleId = `modal-title-${uid}`;'));
  assert.ok(modal.includes('aria-labelledby={titleId}') && modal.includes('id={titleId}'));
  const wizard = source('SoftEtherWizard.svelte');
  assert.ok(wizard.includes('active={!covered}'));
});

test('the wizard keeps the user informed and the focus where the work is', () => {
  const wizard = source('SoftEtherWizard.svelte');
  const approval = wizard.slice(wizard.indexOf('{#if view}'), wizard.indexOf('{:else}', wizard.indexOf('{#if view}')));
  assert.ok(approval.includes(`{#if busy}<p class="note" role="status">{tr('Checking the certificate and saving…')}</p>{/if}`));
  assert.ok(wizard.includes('bind:this={nameInput}'));
  assert.ok(wizard.includes('[aria-invalid="true"]'));
  assert.ok(wizard.includes('modal?.focusPrimary()'));
  assert.ok(source('Modal.svelte').includes('export function focusPrimary()'));
});

test('latest(): only the newest request is current; a dropped one never is', () => {
  const requests = latest();
  const first = requests.start();
  assert.ok(requests.isCurrent(first));
  const second = requests.start();
  assert.ok(!requests.isCurrent(first), 'a replaced request is stale');
  assert.ok(requests.isCurrent(second));
  requests.drop();
  assert.ok(!requests.isCurrent(second), 'a cancelled request is stale');
  const third = requests.start();
  assert.ok(requests.isCurrent(third) && !requests.isCurrent(second) && !requests.isCurrent(first));
  // Each series counts on its own.
  const other = latest();
  other.start();
  assert.ok(requests.isCurrent(third));
});

test('the wizard asks the backend only through its two calls and shows the backend errors', () => {
  const wizard = source('SoftEtherWizard.svelte');
  for (const call of [
    'api.softetherInspect(toInput(form))',
    'api.softetherCreate(toInput(form), view.sha256)',
    'validateForm(form, tr)',
    'wizardError(e)',
    'fieldErrorsOf(error.fields)',
    'approvalMessage(view, i18n.language, tr)',
  ]) {
    assert.ok(wizard.includes(call), call);
  }
  // An answer to a cancelled or replaced request is dropped.
  assert.ok(wizard.includes('const requests = latest();'));
  assert.ok(wizard.includes('if (requests.isCurrent(mine))'));
  assert.ok(wizard.includes('requests.drop();'));
  assert.ok(wizard.includes('type="password"'));
  // Each field error is tied to its input; nothing of the form reaches the console.
  for (const field of ['name', 'host', 'port', 'hub', 'user', 'password']) {
    assert.ok(wizard.includes(`{@render fieldError('${field}')}`), field);
    assert.ok(wizard.includes(`aria-describedby={describedBy('${field}')}`), field);
  }
  assert.ok(!/console\.(log|info|debug|warn)\(/.test(wizard));
});
```

- [ ] **Step 2: Run it** — `cd app/ui && node --test src/lib/manage/softether.test.ts` → the file fails to load (`latest` is not exported yet); with `latest` in place the four wiring tests fail (no entry in the Sidebar, no `SoftEtherWizard.svelte`: `ENOENT`, no `active` / title id in Modal).

- [ ] **Step 3: Implement**

`app/ui/src/lib/manage/SoftEtherWizard.svelte`:

```svelte
<script lang="ts">
  // **New → SoftEther…** (spec 2026-12-15-softether-wizard-design.md). Step 1, the form: checked here as the
  // backend checks it (softether.ts); **Next** asks the backend to read the server's certificate (one curl run, at
  // most 15 s). **Cancel** while it runs drops the answer (the run ends by itself). Step 2, the approval: subject,
  // issuer, validity, SHA-256 fingerprint and the warnings; **Trust and Create** saves the OpenVPN connection, the
  // backend selects it (its editor opens) and the wizard closes. A certificate that changed in between comes back
  // to step 2 with a line saying so. Nothing is saved before **Trust and Create** succeeds. Escape is **Cancel**
  // unless one of the window's alerts covers the wizard (`covered`). The focus goes to the Name field when the form
  // shows, to the first field with an error after a check, and to **Trust and Create** on the approval.
  import { api, type CertApprovalView, type SoftEtherFieldName } from '../api';
  import Icon from '../Icon.svelte';
  import { i18n, tr } from '../l10n.svelte';
  import Modal, { type ModalButton } from './Modal.svelte';
  import {
    approvalMessage,
    emptyForm,
    fieldErrorsOf,
    latest,
    toInput,
    validateForm,
    wizardError,
    type FieldErrors,
    type SoftEtherForm,
  } from './softether';

  let {
    covered = false,
    onclose,
  }: {
    /// One of the window's alerts is shown on top: Escape is left to it.
    covered?: boolean;
    onclose: () => void;
  } = $props();

  let form = $state<SoftEtherForm>(emptyForm());
  let errors = $state<FieldErrors>({});
  /// The line above the buttons: a read or save error, or "the certificate changed".
  let problem = $state<string | null>(null);
  /// Step 2's certificate; null: step 1.
  let view = $state<CertApprovalView | null>(null);
  let busy = $state(false);
  /// The running request: an answer to an older one (cancelled or replaced) is dropped.
  const requests = latest();

  let modal: ReturnType<typeof Modal> | undefined = $state();
  let fieldset: HTMLFieldSetElement | undefined = $state();
  let nameInput: HTMLInputElement | undefined = $state();

  $effect(() => {
    void errors; // runs again after every check, for its first field error
    if (busy || covered) return;
    if (view) modal?.focusPrimary();
    else (fieldset?.querySelector<HTMLInputElement>('[aria-invalid="true"]') ?? nameInput)?.focus();
  });

  /// The id of a field's error line, while it has one (its input's `aria-describedby`).
  const describedBy = (field: SoftEtherFieldName) => (errors[field] ? `softether-${field}-error` : undefined);

  async function next() {
    errors = validateForm(form, tr);
    problem = null;
    if (Object.keys(errors).length > 0) return;
    const mine = requests.start();
    busy = true;
    try {
      const approval = await api.softetherInspect(toInput(form));
      if (requests.isCurrent(mine)) view = approval;
    } catch (e) {
      if (requests.isCurrent(mine)) show(e);
    } finally {
      if (requests.isCurrent(mine)) busy = false;
    }
  }

  async function create() {
    if (!view) return;
    const mine = requests.start();
    busy = true;
    problem = null;
    try {
      await api.softetherCreate(toInput(form), view.sha256);
      if (requests.isCurrent(mine)) onclose();
    } catch (e) {
      if (requests.isCurrent(mine)) show(e);
    } finally {
      if (requests.isCurrent(mine)) busy = false;
    }
  }

  function show(e: unknown) {
    const error = wizardError(e);
    if (error.type === 'invalid') {
      errors = fieldErrorsOf(error.fields);
      view = null;
    } else if (error.type === 'changed') {
      view = error.view;
      problem = error.message;
    } else {
      problem = error.message;
    }
  }

  function back() {
    view = null;
    problem = null;
  }

  function cancel() {
    requests.drop();
    if (busy) busy = false;
    else onclose();
  }

  // While the certificate is read only Cancel is offered (it drops the answer); while the connection is saved
  // nothing is (the save is not undone by closing).
  const buttons = $derived.by((): ModalButton[] => {
    if (busy) return view ? [] : [{ label: tr('Cancel'), kind: 'cancel', action: cancel }];
    if (view) {
      return [
        { label: tr('Cancel'), kind: 'cancel', action: cancel },
        { label: tr('Back'), action: back },
        { label: tr('Trust and Create'), kind: 'primary', action: () => create().catch(console.error) },
      ];
    }
    return [
      { label: tr('Cancel'), kind: 'cancel', action: cancel },
      { label: tr('Next'), kind: 'primary', action: () => next().catch(console.error) },
    ];
  });
</script>

{#snippet fieldError(field: SoftEtherFieldName)}
  {#if errors[field]}<p class="error" id={`softether-${field}-error`}>{errors[field]}</p>{/if}
{/snippet}

<Modal
  bind:this={modal}
  active={!covered}
  title={view ? tr("Check the Server's Certificate") : tr('New SoftEther Connection')}
  message={view ? approvalMessage(view, i18n.language, tr) : ''}
  {buttons}
>
  {#if view}
    {#each view.warnings as warning (warning)}
      <p class="warn"><Icon name="warning" /><span>{warning}</span></p>
    {/each}
    {#if busy}<p class="note" role="status">{tr('Checking the certificate and saving…')}</p>{/if}
  {:else}
    <fieldset class="softether" disabled={busy} bind:this={fieldset}>
      <label class="field">
        <span>{tr('Name')}</span>
        <input
          type="text"
          autocomplete="off"
          placeholder={tr('Empty: the host name.')}
          bind:this={nameInput}
          aria-invalid={errors.name ? 'true' : undefined}
          aria-describedby={describedBy('name')}
          bind:value={form.name}
        />
      </label>
      {@render fieldError('name')}
      <label class="field">
        <span>{tr('Host name or IP address')}</span>
        <input
          type="text"
          autocomplete="off"
          spellcheck="false"
          placeholder="vpn.example.com"
          aria-invalid={errors.host ? 'true' : undefined}
          aria-describedby={describedBy('host')}
          bind:value={form.host}
        />
      </label>
      {@render fieldError('host')}
      <label class="field">
        <span>{tr('Port')}</span>
        <input
          type="text"
          inputmode="numeric"
          autocomplete="off"
          aria-invalid={errors.port ? 'true' : undefined}
          aria-describedby={describedBy('port')}
          bind:value={form.port}
        />
      </label>
      {@render fieldError('port')}
      <label class="field">
        <span>{tr('HUB (virtual hub)')}</span>
        <input
          type="text"
          autocomplete="off"
          spellcheck="false"
          aria-invalid={errors.hub ? 'true' : undefined}
          aria-describedby={describedBy('hub')}
          bind:value={form.hub}
        />
      </label>
      {@render fieldError('hub')}
      <label class="field">
        <span>{tr('Username')}</span>
        <input
          type="text"
          autocomplete="off"
          spellcheck="false"
          placeholder={tr('Without @HUB: the wizard adds it.')}
          aria-invalid={errors.user ? 'true' : undefined}
          aria-describedby={describedBy('user')}
          bind:value={form.user}
        />
      </label>
      {@render fieldError('user')}
      <label class="field">
        <span>{tr('Password')}</span>
        <input
          type="password"
          autocomplete="off"
          placeholder={tr('Empty: asked when connecting.')}
          aria-invalid={errors.password ? 'true' : undefined}
          aria-describedby={describedBy('password')}
          bind:value={form.password}
        />
      </label>
      {@render fieldError('password')}
    </fieldset>
    {#if busy}<p class="note" role="status">{tr("Reading the server's certificate…")}</p>{/if}
  {/if}
  {#if problem}<p class="error" role="alert">{problem}</p>{/if}
</Modal>

<style>
  .softether {
    display: grid;
    gap: var(--space-3);
    margin: 0 0 var(--space-3);
    padding: 0;
    border: 0;
  }
  .field {
    display: grid;
    grid-template-columns: minmax(120px, 34%) 1fr;
    align-items: center;
    gap: var(--space-3);
  }
  .field > span:first-child,
  .note {
    color: var(--secondary);
  }
  .note,
  .error,
  .warn {
    margin: var(--space-2) 0 0;
    font-size: var(--text-md);
  }
  .error {
    color: var(--state-fail-text);
  }
  .warn {
    display: flex;
    gap: var(--space-2);
    align-items: flex-start;
    color: var(--state-busy-text);
  }
</style>
```

`app/ui/src/lib/manage/softether.ts`, appended (the wizard's request counter, unit-tested):

```ts
/// A series of requests of which only the newest counts: an answer to a replaced or dropped one is ignored.
export interface Latest {
  /// A new request; the previous one is no longer current. Returns its ticket.
  start(): number;
  /// The request with this ticket is still the newest and was not dropped.
  isCurrent(ticket: number): boolean;
  /// The running request is dropped (cancelled): its answer is ignored.
  drop(): void;
}

/// A new series (the wizard's certificate read and save; **Cancel** drops the running one).
export function latest(): Latest {
  let current = 0;
  return {
    start: () => ++current,
    isCurrent: (ticket) => ticket === current,
    drop: () => {
      current += 1;
    },
  };
}
```

`app/ui/src/lib/manage/Modal.svelte` (every other alert keeps its behaviour: `active` defaults to true):
- prop `active = true` (type: `/// False while another alert covers this one: Escape is left to that one.` `active?: boolean;`), and `if (!active) return;` first in `keydown`;
- the title's id unique per alert: `const uid = $props.id();` `` const titleId = `modal-title-${uid}`; ``, used as `aria-labelledby={titleId}` and `<h1 id={titleId}>`;
- `let alert: HTMLDivElement | undefined = $state();` bound to the `.alert` div, and `export function focusPrimary() { alert?.querySelector<HTMLButtonElement>('.buttons button.primary')?.focus(); }`.

`app/ui/src/lib/manage/Sidebar.svelte`:
- import: `import { softEtherOffered } from './softether';`
- props: add `onsoftether = () => {},` after `onimport,` in the destructuring, and in the type after `onimport: () => void;`:

```ts
    /// **SoftEther…**: opens the wizard (offered while OpenVPN connections can be added).
    onsoftether?: () => void;
```

- in the menu, directly after the `{#each kinds …}{/each}` block:

```svelte
        {#if softEtherOffered(kinds)}
          <button
            role="menuitem"
            data-action="softether"
            onclick={() => {
              menuOpen = false;
              onsoftether();
            }}>{tr('SoftEther…')}</button
          >
        {/if}
```

- extend the script's top comment: "… creates a connection of a kind (or, with **SoftEther…**, through the SoftEther wizard), a folder, …".

`app/ui/src/lib/manage/Manage.svelte`:
- import `import SoftEtherWizard from './SoftEtherWizard.svelte';`
- state, after `let choice = $state(0);`:

```ts
  /// The SoftEther wizard is open (New → SoftEther…).
  let softEther = $state(false);
  /// One of the window's alerts is shown (on top of the wizard, which leaves Escape to it).
  const covered = $derived(!!(vm?.manage.pending || vm?.manage.question || notice || report));
```

- `<Sidebar …>`: add `onsoftether={() => (softEther = true)}` after `onimport={…}`.
- directly **before** the `{#if vm?.manage.pending} … {/if}` modal chain, so the window's alerts (unsaved changes, questions, notices, reports) stack on top of the wizard, which stays mounted under them:

```svelte
<!-- Before the window's alerts: they stack on top of the wizard, which stays mounted (its form survives). -->
{#if softEther}
  <SoftEtherWizard {covered} onclose={() => (softEther = false)} />
{/if}
```

Add to `strings.json`:

```json
    "SoftEther…": {
      "hu": "SoftEther…",
      "scope": "app"
    },
    "New SoftEther Connection": {
      "hu": "Új SoftEther-kapcsolat",
      "scope": "app"
    },
    "Check the Server's Certificate": {
      "hu": "A szerver tanúsítványának ellenőrzése",
      "scope": "app"
    },
    "Host name or IP address": {
      "hu": "Szerver neve vagy IP-címe",
      "scope": "app"
    },
    "HUB (virtual hub)": {
      "hu": "HUB (virtuális hub)",
      "scope": "app"
    },
    "Empty: the host name.": {
      "hu": "Ha üres: a szerver neve.",
      "scope": "app"
    },
    "Without @HUB: the wizard adds it.": {
      "hu": "@HUB nélkül: a varázsló hozzáteszi.",
      "scope": "app"
    },
    "Empty: asked when connecting.": {
      "hu": "Ha üres, csatlakozáskor kéri.",
      "scope": "app"
    },
    "Reading the server's certificate…": {
      "hu": "A szerver tanúsítványának beolvasása…",
      "scope": "app"
    },
    "Trust and Create": {
      "hu": "Elfogadás és létrehozás",
      "scope": "app"
    },
    "Checking the certificate and saving…": {
      "hu": "A tanúsítvány ellenőrzése és mentés…",
      "scope": "app"
    }
```

- [ ] **Step 4: Run** — `cd app/ui && node --test src/lib/manage/softether.test.ts src/lib/l10n.test.ts` → pass (the l10n test also checks no hard-coded markup text: `placeholder="vpn.example.com"` is on its allow list); `npm run check` → 0 errors and 0 warnings; `scripts/check-l10n.sh` → OK.

- [ ] **Step 5: Smoke (UI changed; heads-up to the user before the macOS run, unlocked screen)** — `scripts/smoke-manage.sh` (or the smoke command `docs/RELEASING.md` names) in English and Hungarian: the New menu shows **SoftEther…** after the kinds; the form opens; **Next** with an empty form shows the field texts; **Cancel** closes. No real server is contacted.

- [ ] **Step 6: Commit**

```bash
git add app/ui/src/lib/manage/SoftEtherWizard.svelte app/ui/src/lib/manage/Modal.svelte app/ui/src/lib/manage/softether.ts app/ui/src/lib/manage/Sidebar.svelte app/ui/src/lib/manage/Manage.svelte app/ui/src/lib/manage/softether.test.ts crates/core/l10n/strings.json
git commit -m "ui: New → SoftEther… wizard" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 10: The SoftEther failure reason

**Files:**
- Modify: `crates/app-core/src/failure_reason.rs` (enum ~8-22, `worth_retrying` ~26-34, after `classify` ~93-102, `plain` ~107-121), `app/src-tauri/src/notifications.rs` (`classify` ~62-69), `crates/core/l10n/strings.json`
- Test: `crates/app-core/tests/failure_reason_softether.rs`

- [ ] **Step 1: Write the failing test** — `crates/app-core/tests/failure_reason_softether.rs`:

```rust
//! A certificate failure of a connection the SoftEther wizard made (its config's first line is `# SoftEther:`)
//! says the approved certificate changed; every other connection keeps today's reason. The config is read only for
//! a certificate failure (the check is lazy).

use macvpn_app_core::failure_reason::{FailureKind, classify_with, plain};
use macvpn_core::l10n::AppLanguage;
use macvpn_core::softether::is_softether_config;
use std::cell::Cell;

const WIZARD: &str = "# SoftEther: vpn.example.com:5555 HUB SALES\nclient\n";
const OTHER: &str = "client\ndev tun\nremote vpn.example.com 1194\n";

fn lines(text: &[&str]) -> Vec<String> {
    text.iter().map(|s| s.to_string()).collect()
}

#[test]
fn a_wizard_connection_with_a_verify_error_gets_the_softether_reason() {
    AppLanguage::set_thread_override(Some(AppLanguage::En));
    let verify = lines(&["TLS: Initial packet", "VERIFY ERROR: depth=0, error=self-signed certificate: CN=vpn.example.com"]);
    let failed = lines(&["OpenSSL: error:0A000086:SSL routines::certificate verify failed"]);
    let mismatch = lines(&[
        "VERIFY X509NAME ERROR: CN=other.example.com, must be vpn.example.com",
        "OpenSSL: error:0A000086:SSL routines::certificate verify failed",
    ]);
    for log in [&verify, &failed, &mismatch] {
        assert_eq!(classify_with(log, || is_softether_config(WIZARD)), FailureKind::ApprovedCertificateChanged);
        assert_eq!(classify_with(log, || is_softether_config(OTHER)), FailureKind::CertificateProblem);
        // The config cannot be read.
        assert_eq!(classify_with(log, || false), FailureKind::CertificateProblem);
    }
    assert_eq!(
        plain(FailureKind::ApprovedCertificateChanged).as_deref(),
        Some("The server's certificate changed or is not the approved one. Check with the server's administrator, then create the connection again.")
    );
    assert!(!FailureKind::ApprovedCertificateChanged.worth_retrying());
    AppLanguage::set_thread_override(None);
}

#[test]
fn the_softether_reason_in_hungarian() {
    AppLanguage::set_thread_override(Some(AppLanguage::Hu));
    assert_eq!(
        plain(FailureKind::ApprovedCertificateChanged).as_deref(),
        Some("A szerver tanúsítványa megváltozott, vagy nem a jóváhagyott. Egyeztess a szerver rendszergazdájával, majd hozd létre újra a kapcsolatot.")
    );
    AppLanguage::set_thread_override(None);
}

#[test]
fn other_failures_never_read_the_config() {
    let read = Cell::new(false);
    let auth = lines(&["AUTH: Received control message: AUTH_FAILED"]);
    let kind = classify_with(&auth, || {
        read.set(true);
        is_softether_config(WIZARD)
    });
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(!read.get());
}
```

- [ ] **Step 2: Run it** — `cargo test -p macvpn-app-core --test failure_reason_softether` → fails to compile (`classify_with`, `ApprovedCertificateChanged` not found).

- [ ] **Step 3: Implement** in `crates/app-core/src/failure_reason.rs`:

enum `FailureKind`, after `CertificateProblem,`:

```rust
    /// A certificate failure of a connection the SoftEther wizard made: the server no longer presents the approved
    /// certificate. Not retried: the user checks with the administrator and creates the connection again.
    ApprovedCertificateChanged,
```

`worth_retrying`: add `| FailureKind::ApprovedCertificateChanged` to the `matches!` list. Doc: "(not for a refused password or certificate, …)" stays true.

after `classify`:

```rust
/// [`classify`] for one connection: a certificate failure of a config the SoftEther wizard wrote is
/// [`FailureKind::ApprovedCertificateChanged`]. `is_softether` tells whether the stored config is one
/// ([`macvpn_core::softether::is_softether_config`]; `false` when it cannot be read); it is called only for a
/// certificate failure, so other failures never read the config.
pub fn classify_with(lines: &[String], is_softether: impl FnOnce() -> bool) -> FailureKind {
    match classify(lines) {
        FailureKind::CertificateProblem if is_softether() => FailureKind::ApprovedCertificateChanged,
        kind => kind,
    }
}
```

`plain`, after the `CertificateProblem` arm:

```rust
        FailureKind::ApprovedCertificateChanged => l10n::tr(
            "The server's certificate changed or is not the approved one. Check with the server's administrator, then create the connection again.",
            &[],
        ),
```

`app/src-tauri/src/notifications.rs`, `classify`:

```rust
/// The category of the connection's current log (its last 256 KiB, the tailer's first window), for a failure's
/// reason in plain words; a certificate failure of a SoftEther wizard connection gets its own reason (its stored
/// config is read only then, wiped after the check). Reads a file or asks the service: never on the manager's thread.
pub fn classify(state: &AppState, key: &str) -> FailureKind {
    let Some(id) = parse_uuid(key) else { return FailureKind::Unknown };
    let Some(source) = state.helper.log_source(&id) else { return FailureKind::Unknown };
    let lines = LogTailer::with_source(source).read_new();
    failure_reason::classify_with(&lines, || {
        state.connections.deps().store.load_config_wiped(&id).is_ok_and(|config| is_softether_config(&config))
    })
}
```

(with `use macvpn_core::softether::is_softether_config;` among the imports; `load_config_wiped` because the config
may hold an inline `<key>`: the parse-only read is wiped, as `deps.rs` asks)

```rust
```

Add to `strings.json`:

```json
    "The server's certificate changed or is not the approved one. Check with the server's administrator, then create the connection again.": {
      "hu": "A szerver tanúsítványa megváltozott, vagy nem a jóváhagyott. Egyeztess a szerver rendszergazdájával, majd hozd létre újra a kapcsolatot.",
      "scope": "app"
    }
```

- [ ] **Step 4: Run** — `cargo test -p macvpn-app-core --test failure_reason_softether --test failure_reason --test reconnect_planner` → pass; `cargo test -p macvpn-app-core --test l10n_coverage` → pass; `cargo test -p macvpn-app --bin macvpn-app notifications` → pass; `cargo clippy -p macvpn-app-core -p macvpn-app --all-targets -- -D warnings`.

- [ ] **Step 5: Commit**

```bash
git add crates/app-core/src/failure_reason.rs crates/app-core/tests/failure_reason_softether.rs app/src-tauri/src/notifications.rs crates/core/l10n/strings.json
git commit -m "app-core: a SoftEther connection's certificate failure says the approved certificate changed" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 11: Documentation

**Files:**
- Modify: `docs/user-guide.en.md` / `.hu.md` (new 3.8 after 3.7 Certificates ~403-414; Contents line 3 ~90; "What's new in 2.1" list ~13-25)
- Modify: `docs/winvpn-user-guide.en.md` / `.hu.md` (new 3.11 after 3.10 Certificates ~340-351; Contents line 3 ~58; its "What's new" list if it has one)
- Modify: `docs/linvpn-user-guide.en.md` / `.hu.md` (new 3.8 after 3.7 ~252-257; Contents line 3 ~15)
- Modify: `docs/how-to.en.md` / `.hu.md` (new section 27 at the end; Contents)
- Modify: `docs/winvpn-how-to.en.md` / `.hu.md` (new section 33 at the end; Contents)
- Modify: `docs/architecture.md` (new `### The SoftEther wizard (2.1.21)` after `### Managed configs (2.1.17)` ~1673; one line in `### Failure reasons and connection notices` ~1305)
- Modify: `docs/manual-test-checklist.md` (new section after `## VPN a bejelentkezés előtt (WinVPN, 2026-12-09)` ~332)

There is no LinVPN how-to; the LinVPN guide's section covers it. The version is written as 2.1.21; if the release gets another number, change it in these files at release time.

- [ ] **Step 1: User guides, English.** Insert this section (MacVPN: `### 3.8 SoftEther servers` after 3.7; WinVPN: `### 3.11 SoftEther servers` after 3.10; LinVPN: `### 3.8 SoftEther servers` after 3.7). `<App>` is MacVPN / WinVPN / LinVPN in the respective file:

```markdown
### 3.8 SoftEther servers

A SoftEther VPN Server also accepts OpenVPN clients on its normal port, so <App> connects to it as an OpenVPN connection. You need only what the server's administrator gives you: the server's **host name** (or IP address), the **port** (5555 unless told otherwise; 443, 992 and 1194 also work when they are open), the **HUB** (virtual hub), your **user name** and **password**. The server's OpenVPN function must be on (it is by default).

1. **New → SoftEther…**
2. Fill in the form. **Name** may stay empty (the host name is used). Enter the user name **without** `@HUB`: the wizard adds it. Leave the password empty if you want to be asked for it at every connect.
3. **Next** reads the server's certificate (a few seconds). If the host or port is wrong, the form says so: the host name was not found, nothing answers on the port, the port is not a TLS server, or the server did not answer in time.
4. Check the certificate: subject, issuer, validity and the **SHA-256 fingerprint**. A SoftEther server usually has a **self-signed** certificate, which nobody else vouches for: compare the fingerprint with the one your administrator gives you (in the SoftEther Server Manager: **Encryption and Network** → **Show** of the server certificate). The wizard also warns when the certificate is not issued to the host you typed, or has expired.
5. **Trust and Create** saves an ordinary OpenVPN connection and opens it in the editor. Your user name is stored as `user@HUB`, the password in the vault.

The connection trusts **exactly this certificate** (it is in the config as `<ca>`). If the server gets a new certificate, connecting fails and the notification says **The server's certificate changed or is not the approved one. Check with the server's administrator, then create the connection again.** Do that: delete the connection and run **New → SoftEther…** again, after checking the new fingerprint with the administrator.
```

Per-product additions to that section:
- WinVPN: append the line `Older SoftEther servers use the AES-128-CBC cipher, so the connection runs on the TAP-Windows6 driver instead of DCO (see [1.4](#14-openvpn-community)). That is expected.`
- LinVPN: replace "opens it in the editor" with "opens it in the editor; NetworkManager runs it like any OpenVPN connection".

Contents: in line 3 of each Contents list add `[SoftEther servers](#38-softether-servers)` (WinVPN: `(#311-softether-servers)`) to the parenthesised list.

"What's new in 2.1" (MacVPN and WinVPN guides; LinVPN only if it has such a list): add the bullet
`- **SoftEther servers (2.1.21).** **New → SoftEther…** creates an OpenVPN connection to a SoftEther VPN Server from its host, port, HUB, user name and password, after you check the server certificate's fingerprint. See [3.8](#38-softether-servers).` (WinVPN: `[3.11](#311-softether-servers)`).

- [ ] **Step 2: User guides, Hungarian** — the same places (`### 3.8 SoftEther-szerverek`, WinVPN `### 3.11 SoftEther-szerverek`):

```markdown
### 3.8 SoftEther-szerverek

A SoftEther VPN Server a saját portján OpenVPN-klienseket is fogad, ezért a(z) <App> OpenVPN-kapcsolatként csatlakozik hozzá. Csak arra van szükséged, amit a szerver rendszergazdája megad: a szerver **nevére** (vagy IP-címére), a **portra** (5555, ha nem mondtak mást; a 443, a 992 és az 1194 is működik, ha nyitva van), a **HUB**-ra (virtuális hub), a **felhasználónevedre** és a **jelszavadra**. A szerveren be kell legyen kapcsolva az OpenVPN-funkció (alapból be van).

1. **Új → SoftEther…**
2. Töltsd ki az űrlapot. A **Név** maradhat üresen (ilyenkor a szerver neve lesz). A felhasználónevet `@HUB` **nélkül** írd be: a varázsló hozzáteszi. Ha minden csatlakozáskor meg akarod adni a jelszót, hagyd üresen.
3. A **Tovább** beolvassa a szerver tanúsítványát (néhány másodperc). Ha a név vagy a port rossz, az űrlap megmondja: a szerver neve nem található, ezen a porton semmi nem válaszol, a porton nem TLS-szerver fut, vagy a szerver nem válaszolt időben.
4. Ellenőrizd a tanúsítványt: tulajdonos, kiállító, érvényesség és a **SHA-256 ujjlenyomat**. A SoftEther-szervernek általában **saját aláírású** tanúsítványa van, amelyért más nem kezeskedik: egyeztesd az ujjlenyomatot azzal, amelyet a rendszergazdád ad (a SoftEther Server Managerben: **Encryption and Network** → a szervertanúsítvány **Show** gombja). A varázsló akkor is figyelmeztet, ha a tanúsítványt nem a beírt névre állították ki, vagy lejárt.
5. A **Megbízom benne, létrehozás** egy szokásos OpenVPN-kapcsolatot ment, és megnyitja a szerkesztőben. A felhasználónév `felhasználó@HUB` alakban, a jelszó a széfben tárolódik.

A kapcsolat **pontosan ebben a tanúsítványban** bízik meg (a konfigurációban `<ca>`-ként szerepel). Ha a szerver új tanúsítványt kap, a csatlakozás nem sikerül, és az értesítés ezt mondja: **A szerver tanúsítványa megváltozott, vagy nem a jóváhagyott. Egyeztess a szerver rendszergazdájával, majd hozd létre újra a kapcsolatot.** Így tégy: töröld a kapcsolatot, és az új ujjlenyomat egyeztetése után futtasd újra az **Új → SoftEther…** varázslót.
```

Per-product additions (HU): WinVPN — `A régebbi SoftEther-szerverek AES-128-CBC titkosítást használnak, ezért a kapcsolat a DCO helyett a TAP-Windows6 meghajtón fut (lásd [1.4](#14-openvpn-community)). Ez így rendben van.` (the HU heading is `### 1.4 OpenVPN Community`, same slug); LinVPN — "és megnyitja a szerkesztőben" → "és megnyitja a szerkesztőben; a NetworkManager úgy futtatja, mint bármelyik OpenVPN-kapcsolatot". Contents and "Újdonságok a 2.1-ben" as in Step 1, in Hungarian: `- **SoftEther-szerverek (2.1.21).** Az **Új → SoftEther…** a szerver nevéből, portjából, a HUB-ból, a felhasználónévből és a jelszóból OpenVPN-kapcsolatot hoz létre egy SoftEther VPN Serverhez, miután ellenőrizted a szervertanúsítvány ujjlenyomatát. Lásd [3.8](#38-softether-szerverek).` (WinVPN: `[3.11](#311-softether-szerverek)`; the menu's Hungarian **New** is **Új**.)

- [ ] **Step 3: How-tos** — `docs/how-to.en.md` new `## 27. Connect to a SoftEther VPN Server` and `docs/winvpn-how-to.en.md` new `## 33. Connect to a SoftEther VPN Server` (+ the Contents entries `27. [Connect to a SoftEther VPN Server](#27-connect-to-a-softether-vpn-server)` / `33. …(#33-connect-to-a-softether-vpn-server)`):

```markdown
## 27. Connect to a SoftEther VPN Server

1. Ask the server's administrator for the host name, the port (usually 5555), the HUB, your user name and password, and the server certificate's SHA-256 fingerprint.
2. **New → SoftEther…**, fill in the form (the user name without `@HUB`), **Next**.
3. Compare the fingerprint shown with the administrator's. Only if they are the same: **Trust and Create**.
4. Connect as with any connection. If it later says the server's certificate changed, check the new fingerprint with the administrator, delete the connection and create it again.

More: [user guide, 3.8](user-guide.en.md#38-softether-servers).
```

(WinVPN: the link is `winvpn-user-guide.en.md#311-softether-servers`.) Hungarian (`## 27. Csatlakozás SoftEther VPN Serverhez` / `## 33. …`):

```markdown
## 27. Csatlakozás SoftEther VPN Serverhez

1. Kérd el a szerver rendszergazdájától a szerver nevét, a portot (általában 5555), a HUB-ot, a felhasználóneved és a jelszavad, valamint a szervertanúsítvány SHA-256 ujjlenyomatát.
2. **Új → SoftEther…**, töltsd ki az űrlapot (a felhasználónevet `@HUB` nélkül), **Tovább**.
3. Hasonlítsd össze a látott ujjlenyomatot a rendszergazdáéval. Csak ha egyezik: **Megbízom benne, létrehozás**.
4. Csatlakozz, mint bármelyik kapcsolattal. Ha később azt írja, hogy a szerver tanúsítványa megváltozott, egyeztesd az új ujjlenyomatot a rendszergazdával, töröld a kapcsolatot, és hozd létre újra.

Bővebben: [felhasználói útmutató, 3.8](user-guide.hu.md#38-softether-szerverek).
```

- [ ] **Step 4: Architecture** — `docs/architecture.md`, after the `### Managed configs (2.1.17)` section:

```markdown
### The SoftEther wizard (2.1.21)

Spec `superpowers/specs/2026-12-15-softether-wizard-design.md`, plan `superpowers/plans/2026-12-15-softether-wizard.md`.
**New → SoftEther…** creates an ordinary OpenVPN connection (no new kind, no format change) for a SoftEther
server's OpenVPN-compatible TCP listener. `core::softether` (pure) checks the form (`SoftEtherInput::validate`, per
field), picks the pinned CA (`ca_choice`: a self-signed leaf itself, else the top of the chain; a lone
non-self-signed leaf, and a CA-issued leaf whose CN is not the host, are refused), writes the config (`openvpn_config`: first line `# SoftEther: host:port HUB hub`,
`proto tcp-client`, `verify-x509-name <CN> name` only when the leaf's CN is the host, AES-GCM plus CBC ciphers,
`auth SHA1`, the CA inline) and the approval warnings; `x509::Certificate` gained `common_name`, `dns_names` and
`self_issued` for it. `platform-api::curl::peer::CurlPeerCertificates` reads the chain with one curl run (fixed
argv: the shared base arguments, `--insecure --output <null device> --write-out %{certs}`, 15 s, no retry), exposed
as `Platform::peer_certificate_reader()`. app-core's `softether_wizard` and `ConnectionsModel::softether_inspect` /
`softether_create` (create re-reads the chain and refuses a fingerprint other than the approved one) save through
the store and the secret writer (`user@HUB`, the password if given). Trust is the user's approval of the SHA-256
fingerprint; OpenVPN enforces the inline `<ca>` on every connect.
```

and in `### Failure reasons and connection notices` add the bullet:

```markdown
- `failure_reason::classify_with(lines, config)`: a `CertificateProblem` of a config whose first line is
  `# SoftEther:` becomes `ApprovedCertificateChanged` ("The server's certificate changed or is not the approved
  one. …"; not retried); `notifications::classify` passes a closure that reads the stored config only then. The
  row's own failure text (the helper's) is unchanged.
```

- [ ] **Step 5: Manual checklist** — `docs/manual-test-checklist.md`, a new section after `## VPN a bejelentkezés előtt (WinVPN, 2026-12-09)`:

```markdown
## SoftEther varázsló (2026-12-15; macOS, Windows, Linux)

A terv: `docs/superpowers/plans/2026-12-15-softether-wizard.md`; a specifikáció: `docs/superpowers/specs/2026-12-15-softether-wizard-design.md`. Kell egy valódi SoftEther VPN Server bekapcsolt OpenVPN-funkcióval, egy HUB és egy felhasználó. A szerver címét, a HUB-ot és a felhasználónevet ne írd a jegyzetekbe és a repóba.

- [ ] **Új → SoftEther…** a menüben a típusok után áll; ha az OpenVPN hiányzik (System Status), nem látszik
- [ ] Üres űrlap → **Tovább**: minden kötelező mező alatt ott a szöveg, hálózati kérés nincs
- [ ] Rossz szervernév → „A szerver neve nem található…”; rossz port → „Ezen a porton semmi nem válaszol…” vagy „…nem TLS-szerver…”; az űrlap megtartja az értékeket
- [ ] Jó adatok → a 2. lépésben a tulajdonos, a kiállító, az érvényesség és az ujjlenyomat; az ujjlenyomat egyezik a SoftEther Server Manager által mutatottal (macOS-en `openssl s_client -connect <szerver>:<port> </dev/null | openssl x509 -noout -fingerprint -sha256`); „Saját aláírású…” figyelmeztetés
- [ ] **Megbízom benne, létrehozás** → az új OpenVPN-kapcsolat ki van választva, a szerkesztőben a konfiguráció első sora `# SoftEther: …`; a felhasználónév `felhasználó@HUB`
- [ ] Csatlakozás macOS-en → csatlakozik, a forgalom a VPN-en megy (a szerver `redirect-gateway`-t küld)
- [ ] Csatlakozás Windowson (WinVPN-szolgáltatás) → csatlakozik; a naplóban TAP-Windows6 (CBC miatt), nem DCO
- [ ] Csatlakozás Linuxon (NetworkManager) → csatlakozik
- [ ] Rossz jelszó → „A szerver elutasította a bejelentkezést.”
- [ ] A konfigurációban a `<ca>` blokkot egy másik tanúsítványra cserélve, mentés után csatlakozás → az értesítés: „A szerver tanúsítványa megváltozott, vagy nem a jóváhagyott. …”; egy nem SoftEther OpenVPN-kapcsolatnál ugyanez a hiba továbbra is „Egy tanúsítványt nem fogadott el a kapcsolat.”
- [ ] **Mégse** a tanúsítvány olvasása közben → az űrlap marad, semmi nem mentődik; a 2. lépés **Vissza** gombja az értékeket megtartja
```

- [ ] **Step 6: Check the links** — `grep -n 'softether' docs/*.md` lists every new anchor; open each Contents link's target heading and compare the slug (GitHub lowercases and drops punctuation; Hungarian accents stay). `grep -nE 'alphavet|alpha-vet|10\.1\.5\.|10\.1\.18\.|192\.168\.100\.|itcorp|sepsi\.gabor@|devops@' docs/` → nothing new.

- [ ] **Step 7: Commit**

```bash
git add docs/user-guide.en.md docs/user-guide.hu.md docs/winvpn-user-guide.en.md docs/winvpn-user-guide.hu.md docs/linvpn-user-guide.en.md docs/linvpn-user-guide.hu.md docs/how-to.en.md docs/how-to.hu.md docs/winvpn-how-to.en.md docs/winvpn-how-to.hu.md docs/architecture.md docs/manual-test-checklist.md
git commit -m "docs: SoftEther servers (guides, how-tos, architecture, checklist)" -m "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"
```

---

### Task 12: Final verification

**Files:** none new (fixes only, each in its own commit).

- [ ] **Step 1: Format and lint** — `cargo fmt --all --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo clippy --target x86_64-pc-windows-msvc -p macvpn-core -p macvpn-app-core -p macvpn-platform-api -p macvpn-platform-win -- -D warnings` (on this Mac if the target builds, else on the Windows test machine / CI's Windows job).
- [ ] **Step 2: Tests** — `cargo test --workspace`; `scripts/check-windows.sh`; `scripts/check-l10n.sh`; `cd app/ui && npm test && npm run check`.
- [ ] **Step 3: Linux** — CI's Linux job (or the Linux test machine): `cargo clippy -p macvpn-platform-linux --all-targets -- -D warnings` and `cargo test -p macvpn-platform-linux` green.
- [ ] **Step 4: Supply chain unchanged** — `node scripts/third-party-notices.mjs --check`, `node scripts/third-party-notices.mjs --check --os windows`, `node scripts/third-party-notices.mjs --check --os linux` → unchanged (no new crate); `cargo audit` → 0 vulnerabilities; `git diff develop --stat -- Cargo.lock` → no change.
- [ ] **Step 5: Helper untouched** — `git diff develop --stat -- crates/helper` → empty (no root bump needed).
- [ ] **Step 6: Forbidden strings** — `git diff develop | grep -nE 'alphavet|alpha-vet|10\.1\.5\.|10\.1\.18\.|192\.168\.100\.|itcorp|sepsi\.gabor@|devops@'` → no output. Only `vpn.example.com`, `192.0.2.x`, `2001:db8::` appear as addresses.
- [ ] **Step 7: Energy review** — confirm: no timer or poll was added (`git diff develop | grep -nE 'sleep|interval|setInterval|setTimeout|loop \{'` shows nothing new outside tests); the curl run happens only on **Next** / **Trust and Create** with `--max-time 15`; the body goes to the null device (no temp file); the config is read for the failure reason only on a certificate failure. Note: the Windows and Linux runners already wait on the child in 20 ms steps while it runs (existing behaviour, bounded by the 15 s run); no change.
- [ ] **Step 8: Review** — this is a multi-file feature: run `/crit` on the branch diff before merging (CLAUDE.md), process the comments, re-run Steps 1–2.
- [ ] **Step 9: Manual real-server checks** — the `## SoftEther varázsló` section of `docs/manual-test-checklist.md` on macOS, Windows (WinVPN Service, TAP-Windows6) and Linux (NetworkManager). The server's address, HUB and user never go into the repository, a commit message or a log pasted anywhere.
- [ ] **Step 10: Merge** — with every step green, merge `feat/softether-wizard` into `develop` (no fast-forward, as the earlier features), delete the branch/worktree. Release notes go with the version that ships it (`docs/RELEASING.md`).

---

## Self-review notes (resolved while planning)

- **Spec → tasks:** form + validation (T2, T8), certificate read via curl with fixed argv and exit-code mapping (T4), per-platform wiring (T5), approval view + warnings (T3, T6), generated config incl. `verify-x509-name` only on a CN match and CA choice (T3), validator round trip (T3), fingerprint-changed refusal and "nothing saved" (T6), Tauri commands (T7), Svelte two-step wizard + menu entry (T9), l10n EN/HU (each task), SoftEther failure reason (T10), docs (T11), final checks + manual list (T12).
- **Types used across tasks:** `SoftEtherInput`, `ValidInput`, `Field`, `FieldError`, `ApprovedChain`, `ChainError`, `CONFIG_MARKER`, `is_softether_config` (core); `PeerCertificates`, `PeerCertError`, `CurlPeerCertificates`, `PEER_CERT_MAX_TIME` (platform-api; the null device is the platform reader's argument); `Platform::peer_certificate_reader`; `CertApprovalView`, `SoftEtherError` (`Invalid`/`Message`/`Changed`, `text()`), `inspect`, `same_fingerprint` (app-core); `ConnectionsModel::softether_inspect` / `softether_create`; `FailureKind::ApprovedCertificateChanged`, `classify_with`; TS `SoftEtherInput`, `CertApprovalView`, `SoftEtherError`, `SoftEtherFieldName`, `softetherInspect`, `softetherCreate`, `validateForm`, `toInput`, `fieldErrorsOf`, `wizardError`, `approvalMessage`, `softEtherOffered`.

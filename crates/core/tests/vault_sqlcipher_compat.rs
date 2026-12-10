//! Vault files on users' disks keep opening after a SQLCipher upgrade (the bundled one comes with `rusqlite` /
//! `libsqlite3-sys`). A newer SQLCipher could change its defaults (KDF, page size, HMAC) and then fail to read a
//! `vault.db` written by an older release, which would lose the user's data.
//!
//! The fixtures in `tests/fixtures/vault-sqlcipher/` were written once, by MacVPN 2.1.19 (rusqlite 0.40.2,
//! libsqlite3-sys 0.38.2, SQLCipher 4.14.0 community), with the ignored test [`write_sqlcipher_fixtures`]:
//!
//! ```text
//! cargo test -p macvpn-core --features vault --test vault_sqlcipher_compat -- --ignored write_sqlcipher_fixtures
//! ```
//!
//! which refuses to overwrite an existing file. Never regenerate them: their whole point is that an older build
//! wrote them. Every input is fake and fixed: the DEK is the bytes `0x00..=0x1f`, the server `vpn.example.com`, the
//! user `alice`, the secret `fixture-secret`.
//!
//! - `clean/vault.db`: closed normally (WAL checkpointed into the main file).
//! - `hot-wal/vault.db` + `vault.db-wal`: copied while the connection was still open with automatic checkpoints
//!   off, as after a crash; one connection lives only in the WAL.

mod common;

use common::TempDir;
use macvpn_core::fsx;
use macvpn_core::vault::{CURRENT_SCHEMA, Dek, VAULT_FILE, Vault};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const CONNECTION_ID: &str = "11111111-2222-4333-8444-555555555555";
const WAL_CONNECTION_ID: &str = "66666666-7777-4888-9999-AAAAAAAAAAAA";
const NEW_CONNECTION_ID: &str = "BBBBBBBB-CCCC-4DDD-8EEE-FFFFFFFFFFFF";
const FOLDER_ID: &str = "0A0A0A0A-0B0B-4C0C-8D0D-0E0E0E0E0E0E";
const CREDENTIAL_ID: &str = "12121212-3434-4565-8787-909090909090";
const SECRET: &[u8] = b"fixture-secret";

fn dek() -> Dek {
    let bytes: Vec<u8> = (0u8..32).collect();
    Dek::from_bytes(&bytes).expect("32 bytes")
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vault-sqlcipher")
}

/// A config that spans several database pages, so more than one encrypted page (and its HMAC) is read back.
fn long_config() -> String {
    let mut config = String::from("client\nremote vpn.example.com 1194\nproto udp\n");
    for i in 0..400 {
        config.push_str(&format!("# fixture padding line {i:04}\n"));
    }
    config
}

/// Copies one fixture directory into `<tmp>/MacVPN` the way the app's own files look: the directory private and
/// every file created private (0600 on Unix, owner-only ACL on Windows), as [`Vault::open`] requires.
fn install(tmp: &TempDir, fixture: &str, files: &[&str]) -> PathBuf {
    fs::create_dir_all(tmp.path()).unwrap();
    let dir = tmp.path().join("MacVPN");
    fsx::ensure_private_dir(&dir).unwrap();
    for name in files {
        let bytes = fs::read(fixtures().join(fixture).join(name)).unwrap();
        let mut file = fsx::create_new_rw(&dir.join(name), fsx::Access::Private).unwrap();
        file.write_all(&bytes).unwrap();
    }
    dir
}

fn connection_config(vault: &Vault, id: &str) -> Option<String> {
    let blob: Option<Vec<u8>> =
        vault.connection().query_row("SELECT config FROM connections WHERE id = ?1", [id], |r| r.get(0)).ok();
    blob.map(|b| String::from_utf8(b).unwrap())
}

fn assert_fixture_rows(vault: &Vault) {
    let conn = vault.connection();
    assert_eq!(connection_config(vault, CONNECTION_ID), Some(long_config()));
    let meta: String =
        conn.query_row("SELECT meta_json FROM connections WHERE id = ?1", [CONNECTION_ID], |r| r.get(0)).unwrap();
    assert_eq!(meta, r#"{"name":"Fixture VPN"}"#);
    let folder: String = conn.query_row("SELECT name FROM folders WHERE id = ?1", [FOLDER_ID], |r| r.get(0)).unwrap();
    assert_eq!(folder, "Fixture folder");
    let secret: Vec<u8> = conn
        .query_row("SELECT value FROM secrets WHERE connection_id = ?1 AND field = 'password'", [CONNECTION_ID], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(secret, SECRET);
    let (user, password): (String, Vec<u8>) = conn
        .query_row("SELECT username, password FROM credentials WHERE id = ?1", [CREDENTIAL_ID], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!((user.as_str(), password.as_slice()), ("alice", SECRET));
}

/// Writes a new connection, closes, opens again and checks both the old rows and the new one.
fn write_and_reopen(dir: &Path, mut vault: Vault) {
    vault
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO connections(id, kind, meta_json, config, position) VALUES (?1, 'wireguard', ?2, ?3, 9)",
                (NEW_CONNECTION_ID, r#"{"name":"Written after upgrade"}"#, b"[Interface]\n".as_slice()),
            )?;
            Ok(())
        })
        .unwrap();
    vault.close();
    let vault = Vault::open(dir, &dek()).unwrap();
    assert_fixture_rows(&vault);
    assert_eq!(connection_config(&vault, NEW_CONNECTION_ID).as_deref(), Some("[Interface]\n"));
    let integrity: String = vault.connection().query_row("PRAGMA integrity_check", [], |r| r.get(0)).unwrap();
    assert_eq!(integrity, "ok");
    let cipher_integrity = vault
        .connection()
        .prepare("PRAGMA cipher_integrity_check")
        .unwrap()
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .count();
    assert_eq!(cipher_integrity, 0, "cipher_integrity_check reported page errors");
}

/// The vault keeps being SQLCipher 4 (a major version change needs a planned migration, never a silent upgrade).
#[test]
fn bundled_sqlcipher_is_major_version_4() {
    let tmp = TempDir::new();
    fs::create_dir_all(tmp.path()).unwrap();
    let vault = Vault::create(&tmp.path().join("MacVPN"), &dek()).unwrap();
    let version: String = vault.connection().query_row("PRAGMA cipher_version", [], |r| r.get(0)).unwrap();
    assert!(version.starts_with("4."), "unexpected SQLCipher version {version}");
}

#[test]
fn opens_a_clean_vault_written_by_2_1_19() {
    let tmp = TempDir::new();
    let dir = install(&tmp, "clean", &[VAULT_FILE]);
    let vault = Vault::open(&dir, &dek()).unwrap();
    assert!(!vault.is_read_only());
    assert_eq!(vault.schema_version(), CURRENT_SCHEMA);
    assert_fixture_rows(&vault);
    write_and_reopen(&dir, vault);
}

#[test]
fn opens_a_vault_with_a_hot_wal_written_by_2_1_19() {
    let tmp = TempDir::new();
    let wal = format!("{VAULT_FILE}-wal");
    let dir = install(&tmp, "hot-wal", &[VAULT_FILE, &wal]);
    let vault = Vault::open(&dir, &dek()).unwrap();
    assert_fixture_rows(&vault);
    assert_eq!(connection_config(&vault, WAL_CONNECTION_ID).as_deref(), Some("remote vpn.example.com 443\n"));
    write_and_reopen(&dir, vault);
}

/// Writes the fixtures (see the module docs). Run once, on the release the fixtures name; never overwrites.
#[test]
#[ignore = "writes the committed fixtures; run only to create them on the old release"]
fn write_sqlcipher_fixtures() {
    for sub in ["clean", "hot-wal"] {
        assert!(!fixtures().join(sub).exists(), "fixture directory {sub} exists; never regenerate it");
    }
    let tmp = TempDir::new();
    fs::create_dir_all(tmp.path()).unwrap();
    let dir = tmp.path().join("MacVPN");
    let mut vault = Vault::create(&dir, &dek()).unwrap();
    vault
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO folders(id, parent_id, name, color, position) VALUES (?1, NULL, 'Fixture folder', NULL, 0)",
                [FOLDER_ID],
            )?;
            tx.execute(
                "INSERT INTO connections(id, kind, meta_json, config, folder_id, position)
                 VALUES (?1, 'openvpn', ?2, ?3, ?4, 0)",
                (CONNECTION_ID, r#"{"name":"Fixture VPN"}"#, long_config().into_bytes(), FOLDER_ID),
            )?;
            tx.execute(
                "INSERT INTO secrets(connection_id, field, value) VALUES (?1, 'password', ?2)",
                (CONNECTION_ID, SECRET),
            )?;
            tx.execute(
                "INSERT INTO credentials(id, name, username, password, created, updated)
                 VALUES (?1, 'Fixture login', 'alice', ?2, '2026-12-10', '2026-12-10')",
                (CREDENTIAL_ID, SECRET),
            )?;
            Ok(())
        })
        .unwrap();
    vault.close();

    let clean = fixtures().join("clean");
    fs::create_dir_all(&clean).unwrap();
    fs::copy(dir.join(VAULT_FILE), clean.join(VAULT_FILE)).unwrap();

    // Hot WAL: automatic checkpoints off, one more write, then copy while the connection is still open.
    let mut vault = Vault::open(&dir, &dek()).unwrap();
    vault.connection().execute_batch("PRAGMA wal_autocheckpoint = 0;").unwrap();
    vault
        .transaction(|tx| {
            tx.execute(
                "INSERT INTO connections(id, kind, meta_json, config, position) VALUES (?1, 'openvpn', ?2, ?3, 1)",
                (WAL_CONNECTION_ID, r#"{"name":"Only in the WAL"}"#, b"remote vpn.example.com 443\n".as_slice()),
            )?;
            Ok(())
        })
        .unwrap();
    let hot = fixtures().join("hot-wal");
    fs::create_dir_all(&hot).unwrap();
    let wal = format!("{VAULT_FILE}-wal");
    fs::copy(dir.join(VAULT_FILE), hot.join(VAULT_FILE)).unwrap();
    fs::copy(dir.join(&wal), hot.join(&wal)).unwrap();
    drop(vault);
}

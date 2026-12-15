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

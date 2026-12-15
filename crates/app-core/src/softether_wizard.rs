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

//! The managed files as a catalog payload: one connection per importable file, named after the file, with the
//! import's fixes and checks. A file that cannot be imported is reported and left out; its item id is returned so
//! the caller keeps the connection it had (a broken copy never deletes a working connection).

use super::files::strip_credential_files;
pub use super::files::{KeptFile, ManagedFile, ManagedProblem};
use super::scope::{Scope, item_id};
use crate::catalog::payload::{CatalogConnection, CatalogPayload, payload_version};
use crate::dns_settings::DnsSetting;
use crate::importer::{self, AcceptReference};
use crate::l10n;
use crate::models::OTPSetting;
use std::collections::{BTreeMap, HashSet};
use uuid::Uuid;
use zeroize::Zeroizing;

/// The result of [`build_payload`].
pub struct BuiltPayload {
    /// One connection per importable file.
    pub payload: CatalogPayload,
    /// The files that were left out.
    pub problems: Vec<ManagedProblem>,
    /// Item ids whose current connections the caller keeps: the files that failed here, plus the `kept` files given
    /// to [`build_payload`] (files the scan could not read).
    pub failed_items: Vec<Uuid>,
}

/// One entry of [`build_payload`]'s walk: a file to import, or a kept file that only holds on to its name.
enum Entry<'a> {
    File(&'a ManagedFile),
    Kept,
}

/// Builds the payload from `files` and `kept` (the files the scan could not read; they join
/// [`BuiltPayload::failed_items`]). `accept` is the reference check of [`importer::prepare_with`] (production: the
/// trust check).
///
/// The files are taken as the scan lists them: the common ones, then the user's, each by name. A file that cannot
/// be imported and a kept file still hold on to their connection's name, so the names of the others do not change
/// with them (a user's "Office.ovpn" next to a common one is "Office (2)" either way). A file whose item id another
/// file (or a kept one) already has is reported and changes nothing: two such connections cannot be stored.
pub fn build_payload(files: &[ManagedFile], kept: &[KeptFile], accept: AcceptReference<'_>) -> BuiltPayload {
    let mut connections = Vec::new();
    let mut problems = Vec::new();
    let mut failed_items: Vec<Uuid> = kept.iter().map(KeptFile::item_id).collect();
    let mut ids: HashSet<Uuid> = failed_items.iter().copied().collect();
    let mut names = HashSet::new();
    let mut entries: Vec<(Scope, &str, Entry<'_>)> = files
        .iter()
        .map(|f| (f.scope, f.name.as_str(), Entry::File(f)))
        .chain(kept.iter().map(|k| (k.scope, k.name.as_str(), Entry::Kept)))
        .collect();
    entries.sort_by_key(|(scope, name, _)| (*scope == Scope::User, *name));
    for (scope, name, entry) in entries {
        let Entry::File(f) = entry else {
            unique_name(stem(name), &mut names);
            continue;
        };
        let id = item_id(&scope, name);
        if !ids.insert(id) {
            failed_items.push(id);
            problems
                .push(ManagedProblem { file: f.name.clone(), reason: l10n::tr("Another file has the same name", &[]) });
            continue;
        }
        match connection(f, accept) {
            Ok(mut c) => {
                c.name = unique_name(&c.name, &mut names);
                connections.push(c);
            }
            Err(reason) => {
                unique_name(stem(name), &mut names);
                failed_items.push(id);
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

/// A file's connection name: its name without the extension.
fn stem(name: &str) -> &str {
    std::path::Path::new(name).file_stem().and_then(|s| s.to_str()).unwrap_or(name)
}

fn connection(f: &ManagedFile, accept: AcceptReference<'_>) -> Result<CatalogConnection, String> {
    let without_credentials = strip_credential_files(&f.content);
    let prepared = importer::prepare_with(&f.name, &without_credentials, &f.folder, accept).map_err(|e| e.message())?;
    if let Some(issue) = prepared.issues.first() {
        return Err(issue.display());
    }
    Ok(CatalogConnection {
        id: item_id(&f.scope, &f.name),
        name: stem(&f.name).to_string(),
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

fn unique_name(base: &str, taken: &mut HashSet<String>) -> String {
    let mut n = 1;
    let mut name = base.to_string();
    while !taken.insert(name.to_lowercase()) {
        n += 1;
        name = format!("{base} ({n})");
    }
    name
}

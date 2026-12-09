//! The managed folder (spec `2026-12-09-managed-folder-design.md`): VPN configs an administrator copies into an
//! admin-only folder, imported as a read-only catalog under [`MANAGED_CATALOG_ID`]. `scan` reads the file system;
//! `payload` and `trust` (the catalog side) need the `vault` feature.

pub mod files;
#[cfg(feature = "vault")]
pub mod payload;
pub mod scan;
pub mod scope;
#[cfg(feature = "vault")]
pub mod trust;

use uuid::Uuid;

/// The well-known catalog id of the managed subscription (ASCII "managed folder" in the first bytes, a valid v4
/// layout). The app recognises the managed subscription by it. "Managed" in this module always means the managed
/// *folder* (configs an administrator copies in), not the app's "managed connections" (the ones the app stores, as
/// opposed to system VPNs) nor the folder rules' `is_managed`.
pub const MANAGED_CATALOG_ID: Uuid = Uuid::from_u128(0x6d616e61_6765_4466_9f6c_646572000001);

/// The name of the managed root folder in the connection list (also the subscription's name). Not translated: it
/// is stored in the vault; the UI shows the badge text in the user's language.
pub const MANAGED_ROOT_NAME: &str = "Managed";

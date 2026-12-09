//! The managed folder's scopes and item ids.
#![cfg(feature = "vault")]

use macvpn_core::managed::MANAGED_CATALOG_ID;
use macvpn_core::managed::scope::{Scope, item_id, user_folder_matches};

#[test]
fn an_item_id_is_stable_and_depends_on_scope_and_name() {
    let a = item_id(&Scope::Common, "Office.ovpn");
    assert_eq!(a, item_id(&Scope::Common, "Office.ovpn"));
    assert_ne!(a, item_id(&Scope::User, "Office.ovpn"));
    assert_ne!(a, item_id(&Scope::Common, "Home.ovpn"));
    assert_ne!(a, MANAGED_CATALOG_ID);
}

#[test]
fn file_names_compare_like_the_file_system() {
    let same = item_id(&Scope::Common, "office.ovpn") == item_id(&Scope::Common, "OFFICE.ovpn");
    assert_eq!(same, cfg!(any(windows, target_os = "macos")));
}

#[test]
fn the_user_folder_matches_the_login_name() {
    assert!(user_folder_matches("alice", "alice"));
    assert_eq!(user_folder_matches("Alice", "alice"), cfg!(any(windows, target_os = "macos")));
    assert!(!user_folder_matches("bob", "alice"));
    assert!(!user_folder_matches("", ""));
}

#[test]
fn the_managed_catalog_id_is_fixed() {
    assert_eq!(MANAGED_CATALOG_ID.to_string(), "6d616e61-6765-4466-9f6c-646572000001");
}

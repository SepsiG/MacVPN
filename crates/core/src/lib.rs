//! MacVPN core: platform-independent logic shared by the app and the root layer.
//!
//! No macOS API and no `unsafe` code may be used here (see the port spec, section 2). The reference
//! implementation is the Swift `MacVPNCore` (0.4.0); behaviour, messages and file formats are ported exactly.

#![forbid(unsafe_code)]

#[cfg(feature = "vault")]
pub mod catalog;
pub mod certificates;
pub mod client_cert;
pub mod collation;
pub mod config_secrets;
pub mod control;
pub mod credentials;
pub mod date;
pub mod deb_update;
pub mod dns_policy;
pub mod dns_settings;
pub mod dns_wire;
pub mod dns_zones;
pub mod exporter;
pub mod fsx;
pub mod helper_args;
pub mod importer;
pub mod l10n;
pub mod liveness;
pub mod log;
pub mod logd;
pub mod managed;
pub mod management;
pub mod mfa;
pub mod mobileconfig;
pub mod models;
pub mod native;
pub mod netaddr;
pub mod nm_plan;
pub mod openvpn_routing;
pub mod pkcs12;
pub mod plist_xml;
pub mod ranking;
pub mod ras;
pub mod service_proto;
pub mod softether;
pub mod status;
pub mod store;
pub mod swift_base64;
pub mod swift_json;
pub mod swift_str;
pub mod system_otp;
pub mod target_os;
pub mod traffic;
pub mod update;
pub mod url;
pub mod validators;
#[cfg(feature = "vault")]
pub mod vault;
pub mod vpn_networks;
pub mod win_adapters;
pub mod wireguard_keys;
pub mod x509;
pub mod xfrmd;

pub use target_os::TargetOs;

/// The MacVPN version this crate belongs to.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

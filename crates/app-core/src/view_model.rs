//! The serializable view model of the menu popover (and, later, the other windows): the rows in ranking order
//! with their state, the status error line, the tray icon state and the open MFA prompts.

use crate::connections::ManageView;
use crate::credential_prompt::CredentialPromptView;
use crate::manager::{ConnectionItem, FolderSnapshot, ManagerSnapshot, PrelogonEntry};
use crate::pairing::PairingView;
use crate::prompt::PromptView;
use crate::quit::QuitQuestion;
use crate::setup::SetupView;
use crate::shared_credentials::CredentialsView;
use crate::updates::UpdateView;
use crate::vault::VaultState;
use crate::vault_setup::VaultSetupView;
use macvpn_core::control::protocol::escape_unsafe_text;
use macvpn_core::control::registry::PairedClient;
use macvpn_core::l10n;
use macvpn_core::models::{AuthWaitKind, ConnectionState, VPNKind, uuid_string};
use macvpn_core::vault::{ColorSource, FolderColor, FolderTree, TreeEntry};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use uuid::Uuid;

/// The menu bar icon (the Swift `menuBarSymbol`): template glyphs, the system tints them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum TrayIcon {
    /// `shield`: nothing active (grey).
    Idle,
    /// `shield.lefthalf.filled`: a connection is still connecting or reconnecting (a native VPN's approval included),
    /// none waits for the user.
    Connecting,
    /// The same half-filled shield: a connection that is up or connecting has no physical network under it
    /// ([`ViewModel::set_waiting_for_network`]); the tooltip says so.
    WaitingForNetwork,
    /// `checkmark.shield.fill`: a connection is up (or still going down), none is connecting.
    Active,
    /// `exclamationmark.shield.fill`: a failure or a status error (red).
    Failure,
    /// `key.fill`: waiting for authentication (code, web sign-in or credentials).
    Auth,
}

impl TrayIcon {
    /// Several connections: the one needing the user first (authentication, then a failure), then one still in
    /// progress (connecting wins over connected: the icon must never claim a tunnel is up while one is still being
    /// set up, and the settled state follows within a poll), then one up.
    pub fn from_snapshot(s: &ManagerSnapshot) -> TrayIcon {
        if s.awaiting_auth {
            TrayIcon::Auth
        } else if s.has_failure || s.status_error.is_some() {
            TrayIcon::Failure
        } else if s.connecting {
            TrayIcon::Connecting
        } else if s.has_active {
            TrayIcon::Active
        } else {
            TrayIcon::Idle
        }
    }

    /// The icon's tooltip in the current language; `None`: the product name alone.
    pub fn tooltip(self) -> Option<String> {
        match self {
            TrayIcon::Connecting => Some(l10n::tr("MacVPN – Connecting…", &[])),
            TrayIcon::WaitingForNetwork => Some(l10n::tr("MacVPN – Waiting for network…", &[])),
            TrayIcon::Active => Some(l10n::tr("MacVPN – Connected", &[])),
            TrayIcon::Auth => Some(l10n::tr("MacVPN – Waiting for authentication", &[])),
            TrayIcon::Idle | TrayIcon::Failure => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum RowState {
    Disconnected,
    Connecting,
    Connected {
        ip: Option<String>,
        /// Unix time (seconds).
        since: Option<f64>,
    },
    Disconnecting,
    Failed {
        reason: String,
    },
    AwaitingAuth {
        /// `code`, `web` or `credentials`.
        wait: &'static str,
        deadline: Option<f64>,
    },
    /// Up or connecting, but the physical network is gone ([`ViewModel::set_waiting_for_network`]): never from a
    /// `ConnectionState` alone.
    WaitingForNetwork,
    /// Up, but OpenVPN restarts the tunnel itself ([`ViewModel::set_reconnecting`]): never shown as connected.
    Reconnecting,
    /// Disconnected because the tunnel stopped answering ([`ViewModel::set_not_responding`]), until the user acts
    /// or it is up again.
    NotResponding,
    /// Down, and the slow tier tries it again at `at` (Unix seconds; [`ViewModel::set_retrying`]).
    Retrying {
        at: f64,
    },
}

impl From<&ConnectionState> for RowState {
    fn from(state: &ConnectionState) -> Self {
        match state {
            ConnectionState::Disconnected => RowState::Disconnected,
            ConnectionState::Connecting => RowState::Connecting,
            ConnectionState::Connected { ip, since } => {
                RowState::Connected { ip: ip.clone(), since: since.map(|d| d.time_interval_since_1970()) }
            }
            ConnectionState::Disconnecting => RowState::Disconnecting,
            ConnectionState::Failed(reason) => RowState::Failed { reason: reason.clone() },
            ConnectionState::AwaitingAuth(wait) => RowState::AwaitingAuth {
                wait: match wait.kind {
                    AuthWaitKind::Code => "code",
                    AuthWaitKind::Web => "web",
                    AuthWaitKind::Credentials => "credentials",
                },
                deadline: wait.deadline.map(|d| d.time_interval_since_1970()),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RowView {
    /// The connection's UUID string or the system VPN's scutil service ID.
    pub id: String,
    pub name: String,
    /// `WireGuard`, `OpenVPN`, … or the system VPN's type label.
    pub type_label: String,
    /// The server the connection connects to, for the Connections window's search: a native (L2TP / Cisco IPsec)
    /// connection's from its settings here, the others' from their config ([`ViewModel::set_server_hosts`]); `None`
    /// for system VPNs and when there is none. Only the sanitized host: never a port, user name, path, the
    /// account, a secret or any other config text.
    pub server: Option<String>,
    /// False: a system VPN not managed by MacVPN.
    pub managed: bool,
    /// A managed connection's kind (`openvpn`, `wireguard`, …).
    pub kind: Option<&'static str>,
    /// A system VPN whose PSK / password MacVPN can keep (L2TP / Cisco IPsec).
    pub stored_secrets: bool,
    pub pinned: bool,
    /// False: the type cannot start with this setup (or the setup check has not run yet).
    pub available: bool,
    /// Why the row cannot start, once the setup check ran: `SetupReport::unavailable_text` ("Not installed: …",
    /// "Not ready: …"), the engine's or the platform's reason. `None` while it is available and before the first
    /// setup check (the UI then shows the type only). Absent from the JSON when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
    /// The row's engine can be installed or repaired in System Status: the UI links "System Status" after the
    /// reason ([`ViewModel::set_unavailable_kinds`]). Absent from the JSON when false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub setup_link: bool,
    /// "Reconnect Automatically" of a managed connection ([`ViewModel::set_auto_reconnect`]); `None` for system
    /// VPNs and until the app sets it. Absent from the JSON when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_reconnect: Option<bool>,
    #[serde(flatten)]
    pub state: RowState,
    /// The switch shows "on" (the state is active).
    pub switch_on: bool,
    /// The switch can be used (available, and not disconnecting).
    pub switch_enabled: bool,
    /// The paired apps holding the connection through the control API ("Held by …"), sorted.
    pub held_by: Vec<String>,
    /// A team catalog connection: the "Team" badge (`None` for the user's own and system VPNs).
    pub catalog: Option<crate::catalog::CatalogBadge>,
    /// A source connection the user publishes: "Published in “…” (vN)" per publication (empty otherwise).
    pub published: Vec<crate::catalog_publish::PublishedBadge>,
    /// A failed row whose reason names an administrator step (WinVPN 2c: `allow-l2tp-behind-nat`,
    /// `trust-ca-in-windows`): the failure banner offers its button ([`ViewModel::set_admin_actions`]). Absent from
    /// the JSON when `None` (MacVPN).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_action: Option<&'static str>,
    /// A certificate in the connection's config expires within 30 days or has expired ("Certificate expires in 12
    /// days"; [`ViewModel::set_certificate_expiry`]). Absent from the JSON when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_warning: Option<String>,
    /// macOS root layer 15: what the connection's DNS does when it is not simply the VPN's ("The VPN sent no DNS;
    /// internal names will not resolve.", the fallback, a failing VPN DNS, an outdated root layer;
    /// [`ViewModel::set_dns_notes`]). Absent from the JSON when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_note: Option<String>,
    /// WinVPN's pre-logon connection row (read-only: no edit, no ranking, no folders). Absent from the JSON when
    /// `false`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub prelogon: bool,
}

/// One row of the folder tree (spec 3), in display order: per folder its subfolders, then its items (pinned first,
/// then by usage). The contents of collapsed folders are included; the views hide them. An item's other fields are
/// in [`ViewModel::rows`] (same `id`).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum TreeRowView {
    Folder {
        id: String,
        name: String,
        /// The parent folder (`None`: the root).
        parent: Option<String>,
        /// The real nesting depth (0 at the root); the views cap the indentation.
        depth: usize,
        /// The effective colour (a palette id), its source (`own`, `inherited`, `none`) and the own colour.
        color: Option<&'static str>,
        color_source: &'static str,
        own_color: Option<&'static str>,
        collapsed: bool,
        /// The active connections in the folder and all its subfolders.
        active_count: usize,
        /// One of them is connected (the green dot).
        has_connected: bool,
        /// The managed connections in the folder and all its subfolders ("Delete the connections too").
        connection_count: usize,
        /// Every item in the folder and all its subfolders, and its subfolders.
        item_count: usize,
        folder_count: usize,
    },
    Item {
        id: String,
        parent: Option<String>,
        depth: usize,
        color: Option<&'static str>,
        color_source: &'static str,
        /// The item's own colour (an override; `None`: the folder's).
        own_color: Option<&'static str>,
    },
}

fn color_source(source: ColorSource) -> &'static str {
    match source {
        ColorSource::Own => "own",
        ColorSource::Inherited(_) => "inherited",
        ColorSource::None => "none",
    }
}

impl TreeRowView {
    /// The rows of the snapshot's folder tree, with each folder's counts over its whole subtree.
    pub fn build(folders: &FolderSnapshot, states: &HashMap<String, (ConnectionState, bool)>) -> Vec<TreeRowView> {
        let tree = FolderTree::new(folders.folders.clone()).unwrap_or_default();
        let folder_of = |key: &str| folders.placements.get(key).and_then(|p| p.folder).filter(|f| tree.contains(*f));
        // The items directly in each folder.
        let mut direct: HashMap<uuid::Uuid, Vec<&str>> = HashMap::new();
        for entry in &folders.entries {
            if let TreeEntry::Item { key, .. } = entry
                && let Some(folder) = folder_of(key)
            {
                direct.entry(folder).or_default().push(key);
            }
        }
        let own = |c: Option<FolderColor>| c.map(FolderColor::as_str);
        folders
            .entries
            .iter()
            .map(|entry| match entry {
                TreeEntry::Folder { id, depth } => {
                    let node = tree.get(*id);
                    let subtree: Vec<uuid::Uuid> = std::iter::once(*id).chain(tree.descendants(*id)).collect();
                    let keys: Vec<&str> =
                        subtree.iter().flat_map(|f| direct.get(f).into_iter().flatten().copied()).collect();
                    let state = |k: &&str| states.get(*k).map(|(s, _)| s);
                    let (color, source) = tree.folder_color(*id);
                    TreeRowView::Folder {
                        id: uuid_string(id),
                        name: node.map(|n| n.name.clone()).unwrap_or_default(),
                        parent: node.and_then(|n| n.parent).map(|p| uuid_string(&p)),
                        depth: *depth,
                        color: own(color),
                        color_source: color_source(source),
                        own_color: own(node.and_then(|n| n.color)),
                        collapsed: node.is_some_and(|n| n.collapsed),
                        active_count: keys.iter().filter(|k| state(k).is_some_and(ConnectionState::is_active)).count(),
                        has_connected: keys.iter().any(|k| matches!(state(k), Some(ConnectionState::Connected { .. }))),
                        connection_count: keys.iter().filter(|k| states.get(**k).is_some_and(|(_, m)| *m)).count(),
                        item_count: keys.len(),
                        folder_count: subtree.len() - 1,
                    }
                }
                TreeEntry::Item { key, depth } => {
                    let placement = folders.placements.get(key);
                    let own_color = placement.and_then(|p| p.color);
                    let (color, source) = tree.item_color(own_color, folder_of(key));
                    TreeRowView::Item {
                        id: key.clone(),
                        parent: folder_of(key).map(|f| uuid_string(&f)),
                        depth: *depth,
                        color: own(color),
                        color_source: color_source(source),
                        own_color: own(own_color),
                    }
                }
            })
            .collect()
    }
}

/// "Launch at Login": defined in `macvpn-platform-api` and re-exported here (its old home).
pub use macvpn_platform_api::LoginItemView;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ViewModel {
    /// `en` or `hu` (the core's language rule).
    pub language: &'static str,
    pub rows: Vec<RowView>,
    /// WinVPN's pre-logon connection, shown first and apart from `rows` and `tree`. Absent from the JSON when
    /// `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prelogon: Option<RowView>,
    /// The folder tree over `rows` (spec 3): every folder and item in display order.
    pub tree: Vec<TreeRowView>,
    /// Folders can be edited (a folder store is configured); otherwise every item is at the root.
    pub folders_enabled: bool,
    /// Why folders cannot be edited now (the 1.1 data waits for its migration), shown above the tree.
    pub folders_note: Option<String>,
    /// The colour palette's ids, in display order (the `--folder-<id>` tokens).
    pub palette: Vec<&'static str>,
    pub status_error: Option<String>,
    pub tray: TrayIcon,
    pub has_active: bool,
    pub prompts: Vec<PromptView>,
    /// The system status check found nothing missing.
    pub setup_complete: bool,
    pub update: UpdateView,
    /// `None` until the system state was read.
    pub login_item: Option<LoginItemView>,
    /// The Appearance setting (`system` / `light` / `dark`); set by the app. Absent from the JSON when `None`, so
    /// the 1.4 view model is unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub appearance: Option<&'static str>,
    /// The Language setting (`system` / `en` / `hu`; `language` is the language it gives); set by the app. Absent
    /// from the JSON when `None`, so the 1.4 view model is unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language_setting: Option<&'static str>,
    /// The "Connection Notifications" switch (only where notifications can be posted); set by the app. Absent from
    /// the JSON when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_notifications: Option<bool>,
    /// The Connections window: selection, unsaved changes, tab requests, an import's question.
    pub manage: ManageView,
    /// The System Status window.
    pub setup: SetupView,
    /// A quit question being asked (the active-connections question is shown by the menu, and for an update by
    /// the Update window).
    pub quit: Option<QuitQuestion>,
    /// Under the active-connections question: the apps whose sessions quitting ends (`quit::lease_holders_note`).
    pub quit_note: Option<String>,
    /// The control API: the setting, the paired apps, the audit lines.
    pub control: ControlView,
    /// The open pairing requests (each in its `pair-<id>` window).
    pub pairings: Vec<PairingView>,
    /// The open credential prompts (each in its `cred-<id>` window). Never a typed value.
    pub credential_prompts: Vec<CredentialPromptView>,
    /// The Connections window's Credentials section (never a password).
    pub credentials: CredentialsView,
    /// The app's version (the workspace's Cargo version, which the bundle carries too), shown at the bottom of the
    /// menu as "MacVPN <version>".
    pub app_version: &'static str,
    /// The vault's state (never a password or key).
    pub vault: VaultView,
    /// The create window's step (`vault-create`), while it is open. Never a password or the recovery key.
    pub vault_setup: Option<VaultSetupView>,
    /// "Back up everything…" and "Restore from backup…" are offered (the vault is open).
    pub backup_available: bool,
    /// The "Team catalogs" section (`CatalogService::view`). Never a team key, a token or a source's query.
    pub catalogs: Vec<crate::catalog::SubscriptionView>,
    /// The folders a team catalog owns (its root folder and the publisher's tree): folder id → catalog id. They
    /// carry the "Team" badge and are read-only.
    pub team_folders: BTreeMap<String, String>,
    /// The "Publishing" section: the admin keys and the publications. Never a key or a team key.
    pub publishing: PublishingView,
}

/// An admin key in the "Publishing" section: its role and fingerprint, never the seed.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminKeyView {
    /// `primary` or `backup`.
    pub role: &'static str,
    /// The 8 groups of the fingerprint.
    pub fingerprint: String,
    /// Unix time (seconds).
    pub created: f64,
    /// A backup key exported and removed from this Mac (only its public half is kept).
    pub offline: bool,
}

impl From<&macvpn_core::vault::AdminKeyRecord> for AdminKeyView {
    fn from(k: &macvpn_core::vault::AdminKeyRecord) -> Self {
        AdminKeyView {
            role: k.role.as_str(),
            fingerprint: k.fingerprint.to_text(),
            created: k.created.time_interval_since_1970(),
            offline: k.offline,
        }
    }
}

/// The publisher's side (spec 7): empty while the vault is locked.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishingView {
    pub admin_keys: Vec<AdminKeyView>,
    pub publications: Vec<crate::catalog_publish::PublicationView>,
}

impl PublishingView {
    /// From the publisher (nothing while the vault is locked or cannot be read).
    pub fn build(publisher: &crate::catalog_publish::Publisher) -> PublishingView {
        PublishingView {
            admin_keys: publisher.admin_keys().unwrap_or_default().iter().map(AdminKeyView::from).collect(),
            publications: publisher.publications().unwrap_or_default(),
        }
    }
}

/// The vault's part of the view model (spec 2.3). Never a password, a recovery key or a key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultView {
    /// `notCreated`, `locked`, `unlocked` or `legacyReadOnly`.
    pub state: &'static str,
    /// The key-store item exists (the next launch unlocks without the password).
    pub auto_unlock: bool,
    /// The menu shows "Lock now": auto-unlock is off, or the user turned "Show Lock now" on. Only while unlocked.
    pub show_lock_now: bool,
    /// The preference "Show Lock now" itself (the settings switch).
    pub show_lock_now_pref: bool,
    /// The active connections (the locked menu shows only this count).
    pub active_count: usize,
    /// Why the app runs from the old storage (the migration's error), in the legacy read-only mode.
    pub legacy_error: Option<String>,
    /// The `vault-password` window's mode while it is open: `change` (the current password and a new one twice)
    /// or `confirm` (the master password once, to turn auto-unlock on).
    pub password_mode: Option<&'static str>,
}

impl Default for VaultView {
    /// Before the vault was looked at: as unlocked, so nothing is hidden by mistake in the tests of other parts.
    fn default() -> Self {
        VaultView {
            state: "unlocked",
            auto_unlock: true,
            show_lock_now: false,
            show_lock_now_pref: false,
            active_count: 0,
            legacy_error: None,
            password_mode: None,
        }
    }
}

impl VaultView {
    pub fn build(state: &VaultState, auto_unlock: bool, show_lock_now_pref: bool, active_count: usize) -> VaultView {
        let (name, legacy_error) = match state {
            VaultState::NotCreated => ("notCreated", None),
            VaultState::Locked => ("locked", None),
            VaultState::Unlocked => ("unlocked", None),
            // An empty error: the create window runs in migration mode (nothing failed).
            VaultState::LegacyReadOnly { error } => ("legacyReadOnly", Some(error.clone()).filter(|e| !e.is_empty())),
        };
        VaultView {
            state: name,
            auto_unlock,
            show_lock_now: *state == VaultState::Unlocked && (!auto_unlock || show_lock_now_pref),
            show_lock_now_pref,
            active_count,
            legacy_error,
            password_mode: None,
        }
    }

    /// Nothing from the vault may be shown: locked, or no vault yet (and no old storage to read).
    pub fn hides_data(&self) -> bool {
        matches!(self.state, "locked" | "notCreated")
    }
}

/// A paired app in the Connections window's "Paired apps" section. Never the token or its hash.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PairedAppView {
    pub id: String,
    /// Self-reported at pairing.
    pub name: String,
    /// The pinned executable path.
    pub executable: String,
    /// The connection keys it may use.
    pub allowed: Vec<String>,
    /// Unix time (seconds).
    pub created: f64,
    pub last_used: Option<f64>,
    /// The token was last presented from this other executable (the user re-pairs).
    pub path_changed: Option<String>,
}

impl PairedAppView {
    pub fn new(client: &PairedClient, path_changed: Option<&String>) -> Self {
        PairedAppView {
            id: uuid_string(&client.id),
            name: client.name.clone(),
            executable: escape_unsafe_text(&client.executable),
            allowed: client.allowed.clone(),
            created: client.created.time_interval_since_1970(),
            last_used: client.last_used.map(|d| d.time_interval_since_1970()),
            path_changed: path_changed.map(|p| escape_unsafe_text(p)),
        }
    }
}

/// The control API's part of the view model.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlView {
    /// "Allow other apps to control VPNs" is on.
    pub enabled: bool,
    /// The server is running.
    pub running: bool,
    /// Why the server could not start (translated), while the setting is on.
    pub error: Option<String>,
    pub clients: Vec<PairedAppView>,
    /// The latest audit lines ("Control API"), oldest first.
    pub activity: Vec<String>,
}

impl ControlView {
    pub fn build(
        enabled: bool,
        running: bool,
        error: Option<String>,
        clients: &[PairedClient],
        path_changes: &HashMap<Uuid, String>,
        activity: Vec<String>,
    ) -> ControlView {
        let clients = clients.iter().map(|c| PairedAppView::new(c, path_changes.get(&c.id))).collect();
        ControlView { enabled, running, error, clients, activity }
    }
}

/// WinVPN's pre-logon connection as a read-only row: always OpenVPN, never pinned or placed in a folder; its
/// switch only takes it down.
fn prelogon_row(p: &PrelogonEntry) -> RowView {
    RowView {
        id: uuid_string(&p.id),
        name: p.name.clone(),
        type_label: l10n::tr("Pre-logon", &[]),
        server: None,
        managed: false,
        kind: Some(VPNKind::Openvpn.raw_value()),
        stored_secrets: false,
        pinned: false,
        available: true,
        unavailable_reason: None,
        setup_link: false,
        auto_reconnect: None,
        state: RowState::from(&p.state),
        switch_on: p.state.is_active(),
        switch_enabled: p.state != ConnectionState::Disconnecting,
        held_by: Vec::new(),
        catalog: None,
        published: Vec::new(),
        admin_action: None,
        certificate_warning: None,
        dns_note: None,
        prelogon: true,
    }
}

impl ViewModel {
    /// `available`: whether the tools of a managed connection's type are installed (system VPNs always are).
    pub fn build(
        snapshot: &ManagerSnapshot,
        language: &'static str,
        available: impl Fn(VPNKind) -> bool,
        prompts: Vec<PromptView>,
        setup_complete: bool,
    ) -> ViewModel {
        let rows = snapshot
            .items
            .iter()
            .map(|(item, state, pinned)| {
                let (id, type_label, managed, available) = match item {
                    ConnectionItem::Managed(c) => {
                        (uuid_string(&c.id), c.kind.display_name().to_string(), true, available(c.kind))
                    }
                    ConnectionItem::System(s) => (s.id.clone(), s.type_label.clone(), false, true),
                };
                let (kind, stored_secrets) = match item {
                    ConnectionItem::Managed(c) => (Some(c.kind.raw_value()), false),
                    ConnectionItem::System(s) => (None, s.supports_stored_secrets()),
                };
                let server = match item {
                    ConnectionItem::Managed(c) if c.kind.is_native() => {
                        macvpn_core::importer::server_host(c.kind, c.native.as_ref(), "")
                    }
                    _ => None,
                };
                RowView {
                    id,
                    name: item.name().to_string(),
                    type_label,
                    server,
                    managed,
                    kind,
                    stored_secrets,
                    pinned: *pinned,
                    available,
                    unavailable_reason: None,
                    setup_link: false,
                    auto_reconnect: None,
                    state: RowState::from(state),
                    switch_on: state.is_active(),
                    switch_enabled: available && *state != ConnectionState::Disconnecting,
                    held_by: Vec::new(),
                    catalog: None,
                    published: Vec::new(),
                    admin_action: None,
                    certificate_warning: None,
                    dns_note: None,
                    prelogon: false,
                }
            })
            .collect();
        let states: HashMap<String, (ConnectionState, bool)> = snapshot
            .items
            .iter()
            .map(|(item, state, _)| (item.id(), (state.clone(), matches!(item, ConnectionItem::Managed(_)))))
            .collect();
        ViewModel {
            language,
            rows,
            prelogon: snapshot.prelogon.as_ref().map(prelogon_row),
            tree: TreeRowView::build(&snapshot.folders, &states),
            folders_enabled: snapshot.folders.enabled,
            folders_note: None,
            palette: FolderColor::ALL.iter().map(|c| c.as_str()).collect(),
            status_error: snapshot.status_error.clone(),
            tray: TrayIcon::from_snapshot(snapshot),
            has_active: snapshot.has_active,
            prompts,
            setup_complete,
            update: UpdateView::default(),
            login_item: None,
            appearance: None,
            language_setting: None,
            connection_notifications: None,
            manage: ManageView::default(),
            setup: SetupView::default(),
            quit: None,
            quit_note: None,
            control: ControlView::default(),
            pairings: Vec::new(),
            credential_prompts: Vec::new(),
            credentials: CredentialsView::default(),
            app_version: macvpn_core::VERSION,
            vault: VaultView::default(),
            vault_setup: None,
            backup_available: false,
            catalogs: Vec::new(),
            team_folders: BTreeMap::new(),
            publishing: PublishingView::default(),
        }
    }

    /// The platform has no VPN engine yet (`SetupReport::engine_missing`): every row, of every type, is
    /// unavailable with `reason`, and its switch cannot be used. `None`: unchanged.
    pub fn set_engine_missing(&mut self, reason: Option<&str>) {
        self.set_engine_missing_where(reason, &|_| true);
    }

    /// [`Self::set_engine_missing`] for the rows it `concerns` (the managed rows by kind, the system VPNs with
    /// `None`; `SetupReport::needs_service`): WinVPN's native kinds and system VPNs run without the WinVPN Service.
    pub fn set_engine_missing_where(&mut self, reason: Option<&str>, concerns: &dyn Fn(Option<VPNKind>) -> bool) {
        let Some(reason) = reason else { return };
        for row in &mut self.rows {
            let concerned = match (row.managed, row.kind.and_then(VPNKind::from_raw_value)) {
                (true, Some(kind)) => concerns(Some(kind)),
                (true, None) => true,
                (false, _) => concerns(None),
            };
            if !concerned {
                continue;
            }
            row.available = false;
            row.switch_enabled = false;
            row.unavailable_reason = Some(reason.to_string());
        }
    }

    /// The managed connections the platform cannot connect with their settings (`ConnectionManager::
    /// unsupported_reasons`, by row id; WinVPN: an IKEv2 or SSTP setting Windows lacks): each such row is
    /// unavailable with its reason, and its switch cannot be used. A row already unavailable keeps its reason.
    /// Empty (macOS): unchanged.
    pub fn set_unsupported(&mut self, reasons: &HashMap<String, String>) {
        for row in self.rows.iter_mut().filter(|r| r.managed && r.unavailable_reason.is_none()) {
            let Some(reason) = reasons.get(&row.id) else { continue };
            row.available = false;
            row.switch_enabled = false;
            row.unavailable_reason = Some(reason.clone());
        }
    }

    /// The administrator step each failed row's reason offers (`AdminSteps::offered_action`; macOS: none).
    pub fn set_admin_actions(&mut self, offered: &dyn Fn(&str) -> Option<&'static str>) {
        for row in &mut self.rows {
            row.admin_action = match &row.state {
                RowState::Failed { reason } => offered(reason),
                _ => None,
            };
        }
    }

    /// The kinds the platform offers only later (`SetupReport::later_kinds`; WinVPN: the native VPNs): each managed
    /// row of such a kind is unavailable with its reason, and its switch cannot be used. Empty: unchanged.
    pub fn set_later_kinds(&mut self, later: &[(VPNKind, String)]) {
        for row in &mut self.rows {
            let Some((_, reason)) = later.iter().find(|(k, _)| row.kind == Some(k.raw_value())) else { continue };
            row.available = false;
            row.switch_enabled = false;
            row.unavailable_reason = Some(reason.clone());
        }
    }

    /// The managed rows whose kind cannot start (`SetupReport::unavailable_text`), each with its label ("Not
    /// installed: OpenVPN") and whether System Status can fix it (the link). Rows of other kinds and system VPNs
    /// are unchanged. Runs after [`Self::set_engine_missing`] and [`Self::set_later_kinds`]: a row they already made
    /// unavailable keeps their reason.
    pub fn set_unavailable_kinds(&mut self, gate: &dyn Fn(VPNKind) -> Option<(String, bool)>) {
        for row in self.rows.iter_mut().filter(|r| r.managed && r.unavailable_reason.is_none()) {
            let Some(kind) = row.kind.and_then(VPNKind::from_raw_value) else { continue };
            if let Some((label, link)) = gate(kind) {
                row.available = false;
                row.switch_enabled = false;
                row.unavailable_reason = Some(label);
                row.setup_link = link;
            }
        }
    }

    /// "Reconnect Automatically" per managed row (`enabled(id)`, the app's `reconnect::is_enabled`); system VPN rows
    /// stay `None`.
    pub fn set_auto_reconnect(&mut self, enabled: &dyn Fn(&str) -> bool) {
        for row in self.rows.iter_mut().filter(|r| r.managed) {
            row.auto_reconnect = Some(enabled(&row.id));
        }
    }

    /// The connections waiting for network (the reconnect planner's `waiting_for_network`): their rows say so
    /// instead of "connected" / "connecting", a folder dot is green only for a connection really up, and the tray
    /// shows the half-filled shield with "Waiting for network…" unless an authentication wait or a failure wins.
    pub fn set_waiting_for_network(&mut self, keys: &[String]) {
        let mut any = false;
        for row in self.rows.iter_mut().filter(|r| keys.contains(&r.id)) {
            if matches!(row.state, RowState::Connected { .. } | RowState::Connecting) {
                row.state = RowState::WaitingForNetwork;
                any = true;
            }
        }
        if !any {
            return;
        }
        if matches!(self.tray, TrayIcon::Active | TrayIcon::Connecting) {
            self.tray = TrayIcon::WaitingForNetwork;
        }
        self.light_folders();
    }

    /// The connections whose OpenVPN restarts the tunnel itself (the planner's `reconnecting`): their rows say
    /// "Reconnecting…" instead of "connected", and the tray shows the half-filled shield (connecting) instead of the
    /// check mark. Call after [`Self::set_waiting_for_network`] (waiting for network wins).
    pub fn set_reconnecting(&mut self, keys: &[String]) {
        let mut any = false;
        for row in self.rows.iter_mut().filter(|r| keys.contains(&r.id)) {
            if matches!(row.state, RowState::Connected { .. }) {
                row.state = RowState::Reconnecting;
                any = true;
            }
        }
        if !any {
            return;
        }
        if self.tray == TrayIcon::Active {
            self.tray = TrayIcon::Connecting;
        }
        self.light_folders();
    }

    /// The connections found dead and disconnected (the planner's `not_responding`): their rows say "Not
    /// responding" instead of a plain "disconnected", and the tray shows the failure (an authentication wait still
    /// wins). A row connecting again shows that instead.
    pub fn set_not_responding(&mut self, keys: &[String]) {
        let mut any = false;
        for row in self.rows.iter_mut().filter(|r| keys.contains(&r.id)) {
            if row.state == RowState::Disconnected {
                row.state = RowState::NotResponding;
                any = true;
            }
        }
        if any && self.tray != TrayIcon::Auth {
            self.tray = TrayIcon::Failure;
        }
    }

    /// The connections the slow tier tries again later (the planner's `slow_retries`: key, Unix time of the next
    /// attempt): a down row (disconnected, failed or not responding) says "Retrying in … min". Call last.
    pub fn set_retrying(&mut self, retries: &[(String, f64)]) {
        for row in &mut self.rows {
            let Some((_, at)) = retries.iter().find(|(k, _)| *k == row.id) else { continue };
            if matches!(row.state, RowState::Disconnected | RowState::Failed { .. } | RowState::NotResponding) {
                row.state = RowState::Retrying { at: *at };
            }
        }
    }

    /// A folder's dot is green only for a connection really up below it (its folder and every ancestor).
    fn light_folders(&mut self) {
        let parents: HashMap<&str, Option<&str>> = self
            .tree
            .iter()
            .filter_map(|t| match t {
                TreeRowView::Folder { id, parent, .. } => Some((id.as_str(), parent.as_deref())),
                TreeRowView::Item { .. } => None,
            })
            .collect();
        let mut lit: HashSet<&str> = HashSet::new();
        for t in &self.tree {
            let TreeRowView::Item { id, parent, .. } = t else { continue };
            if !self.rows.iter().any(|r| &r.id == id && matches!(r.state, RowState::Connected { .. })) {
                continue;
            }
            let mut folder = parent.as_deref();
            while let Some(f) = folder {
                if !lit.insert(f) {
                    break;
                }
                folder = parents.get(f).copied().flatten();
            }
        }
        let lit: HashSet<String> = lit.into_iter().map(str::to_string).collect();
        for t in &mut self.tree {
            if let TreeRowView::Folder { id, has_connected, .. } = t {
                *has_connected = lit.contains(id.as_str());
            }
        }
    }

    /// The "Team" badges of the catalog connections (`CatalogService::badges`).
    pub fn set_catalog_badges(&mut self, badges: &HashMap<String, crate::catalog::CatalogBadge>) {
        for row in &mut self.rows {
            row.catalog = badges.get(&row.id).cloned();
        }
    }

    /// The expiry warnings of the rows whose config has a certificate that expires within 30 days or has expired
    /// (`ConnectionManager::certificate_expiry`: the earliest `notAfter` by row id), at `now` (Unix seconds).
    pub fn set_certificate_expiry(&mut self, expiry: &HashMap<String, i64>, now: i64) {
        for row in &mut self.rows {
            row.certificate_warning =
                expiry.get(&row.id).and_then(|not_after| crate::editor::certificate_row_warning(*not_after, now));
        }
    }

    /// The DNS hints of the managed rows (`note`: by row id).
    pub fn set_dns_notes(&mut self, note: &dyn Fn(&str) -> Option<String>) {
        for row in self.rows.iter_mut().filter(|r| r.managed) {
            row.dns_note = note(&row.id);
        }
    }

    /// The server hosts read from the configs (`ConnectionManager::server_hosts`), for the rows without one.
    pub fn set_server_hosts(&mut self, hosts: &HashMap<String, String>) {
        for row in &mut self.rows {
            if row.server.is_none() {
                row.server = hosts.get(&row.id).cloned();
            }
        }
    }

    /// The "Published in “…” (vN)" badges of the source connections (`Publisher::published_badges`).
    pub fn set_published_badges(&mut self, badges: &HashMap<String, Vec<crate::catalog_publish::PublishedBadge>>) {
        for row in &mut self.rows {
            row.published = badges.get(&row.id).cloned().unwrap_or_default();
        }
    }

    /// Sets the vault's part. While nothing from the vault may be shown ([`VaultView::hides_data`]) the rows (with
    /// every connection name), the paired apps and the Connections window's selection are removed; only the
    /// number of active connections stays (`vault.active_count`).
    pub fn apply_vault(&mut self, mut vault: VaultView) {
        // With WinVPN's pre-logon row, as the tray counts it.
        vault.active_count = self.rows.iter().chain(&self.prelogon).filter(|r| r.switch_on).count();
        if vault.state == "legacyReadOnly" {
            // The 1.1 data has no folders, and none may be written before the migration (it would block it).
            self.folders_enabled = false;
            self.folders_note = Some(l10n::tr("Folders can be made once your data is in the vault.", &[]));
        }
        if vault.hides_data() {
            self.rows.clear();
            // The folder tree (names, colours, placements) is vault data too; no folder editing either.
            self.tree.clear();
            self.palette.clear();
            self.folders_enabled = false;
            // The shared credentials (names, user names, how many use them) too. The lock dismissed the credential
            // prompts; one still listed is not sent, and an MFA prompt shows no connection name.
            self.credentials = CredentialsView::locked();
            self.credential_prompts.clear();
            for prompt in &mut self.prompts {
                prompt.connection_name.clear();
            }
            self.control.clients.clear();
            self.control.activity.clear();
            // The team catalogs and the publishing side (names, sources, fingerprints) are vault data too.
            self.catalogs.clear();
            self.team_folders.clear();
            self.publishing = PublishingView::default();
            self.manage.selected = None;
            self.manage.dirty.clear();
        }
        self.vault = vault;
    }

    /// The "Held by …" labels: the lease holder names per connection key (`ControlServer::holders`).
    pub fn set_holders(&mut self, holders: &BTreeMap<String, Vec<String>>) {
        for row in &mut self.rows {
            row.held_by = holders.get(&row.id).cloned().unwrap_or_default();
        }
    }
}

//! The DLL's texts in English and Hungarian (plan R9). Each English text is also a key of the shared table
//! `crates/core/l10n/strings.json` with the same Hungarian text (`tests/texts.rs` checks it); the DLL keeps its
//! own copy so LogonUI does not load the core library. Texts the service sends come already translated.

/// The sign-in screen's language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    /// English (the default).
    En,
    /// Hungarian.
    Hu,
}

impl Lang {
    /// Hungarian when the primary language of the Windows display language (`GetUserDefaultUILanguage`) is
    /// Hungarian (`LANG_HUNGARIAN`, 0x0e); English otherwise.
    ///
    /// ```
    /// use WinVPNPLAP::texts::Lang;
    /// assert_eq!(Lang::from_langid(0x040e), Lang::Hu);
    /// assert_eq!(Lang::from_langid(0x0409), Lang::En);
    /// ```
    pub fn from_langid(langid: u16) -> Lang {
        if langid & 0x3ff == 0x0e { Lang::Hu } else { Lang::En }
    }

    /// The `--lang` value the service gets.
    pub fn arg(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Hu => "hu",
        }
    }
}

/// One text of the tiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Text {
    /// The info tile's title (no configs to show, or a problem), and the provider's label.
    Title,
    /// The user name field's label.
    Username,
    /// The password field's label.
    Password,
    /// The private key password field's label.
    KeyPassword,
    /// The one-time code field's label.
    Code,
    /// The submit arrow's tooltip.
    Connect,
    /// Added to the status line when the arrow disconnects.
    PressToDisconnect,
    /// `Connect`'s progress message.
    Connecting,
    /// The tunnel is up.
    Connected,
    /// The connection was taken down from the tile.
    Disconnected,
    /// The info tile while the list is loading.
    Loading,
    /// The service could not be asked.
    ServiceUnavailable,
    /// Another config's connection runs.
    AlreadyRunning,
    /// One attempt took longer than its limit.
    TimedOut,
    /// The user cancelled the attempt.
    Cancelled,
    /// The server asks for a code but gave no prompt.
    ServerAsksForCode,
    /// `Connect` with an empty code field.
    FillInEveryField,
    /// `Connect`'s progress message while the connection is taken down.
    Disconnecting,
}

impl Text {
    /// Every text (the table test checks each has one row).
    pub const ALL: [Text; 18] = [
        Text::Title,
        Text::Username,
        Text::Password,
        Text::KeyPassword,
        Text::Code,
        Text::Connect,
        Text::PressToDisconnect,
        Text::Connecting,
        Text::Connected,
        Text::Disconnected,
        Text::Loading,
        Text::ServiceUnavailable,
        Text::AlreadyRunning,
        Text::TimedOut,
        Text::Cancelled,
        Text::ServerAsksForCode,
        Text::FillInEveryField,
        Text::Disconnecting,
    ];
}

/// (text, English, Hungarian).
pub const TABLE: [(Text, &str, &str); 18] = [
    (Text::Title, "WinVPN pre-logon VPN", "WinVPN bejelentkezés előtti VPN"),
    (Text::Username, "Username", "Felhasználónév"),
    (Text::Password, "Password", "Jelszó"),
    (Text::KeyPassword, "Private key password", "Privát kulcs jelszava"),
    (Text::Code, "One-time code", "Egyszer használatos kód"),
    (Text::Connect, "Connect", "Csatlakozás"),
    (Text::PressToDisconnect, "Press the arrow to disconnect it.", "A nyílra kattintva bonthatod."),
    (Text::Connecting, "Connecting…", "Csatlakozás…"),
    (
        Text::Connected,
        "Connected. You can sign in to Windows now.",
        "Csatlakozva. Most már bejelentkezhetsz a Windowsba.",
    ),
    (Text::Disconnected, "The pre-logon connection was disconnected", "A bejelentkezés előtti kapcsolat bontva"),
    (Text::Loading, "Loading the pre-logon connections…", "A bejelentkezés előtti kapcsolatok betöltése…"),
    (Text::ServiceUnavailable, "The WinVPN Service is not available", "A WinVPN szolgáltatás nem érhető el"),
    (Text::AlreadyRunning, "A pre-logon connection is already running", "Már fut egy bejelentkezés előtti kapcsolat"),
    (Text::TimedOut, "The connection attempt timed out", "A csatlakozási kísérlet túllépte az időkorlátot"),
    (Text::Cancelled, "Cancelled", "Megszakítva"),
    (Text::ServerAsksForCode, "The server asks for a code.", "A szerver kódot kér."),
    (Text::FillInEveryField, "Fill in every field", "Tölts ki minden mezőt"),
    (Text::Disconnecting, "Disconnecting…", "Bontás…"),
];

/// `t` in `lang`.
///
/// ```
/// use WinVPNPLAP::texts::{Lang, Text, text};
/// assert_eq!(text(Text::Cancelled, Lang::Hu), "Megszakítva");
/// ```
pub fn text(t: Text, lang: Lang) -> &'static str {
    let row = TABLE.iter().find(|r| r.0 == t).map_or(("", ""), |r| (r.1, r.2));
    match lang {
        Lang::En => row.0,
        Lang::Hu => row.1,
    }
}

//! A tile's fields and the `Connect` loop's decisions (plan R8, R12, R18, R21). Pure: the COM side asks, then does
//! what the answer says (pipe calls, `QueryContinue`, `SetFieldString`).

use crate::texts::{Lang, Text, text};
use crate::wire::{FieldKind, ListedConfig, Listing, Status};
use std::time::Duration;

/// One attempt's `Connect` time before it is taken down (the wait for the user's code does not count).
pub const ATTEMPT_LIMIT: Duration = Duration::from_secs(60);
/// How often `Connect` asks for the status (the only polling of the design).
pub const POLL: Duration = Duration::from_millis(500);

/// The provider's fields, in descriptor order (the id is the index).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// The tile's title (the config's name).
    Title,
    /// The status line (progress, outcome, the challenge's text).
    Status,
    /// The VPN user name.
    User,
    /// The VPN password.
    Password,
    /// The private key's password.
    KeyPass,
    /// The one-time code (static or the server's challenge).
    Code,
    /// The submit arrow.
    Submit,
}

impl Field {
    /// Every field, in descriptor order.
    pub const ALL: [Field; 7] =
        [Field::Title, Field::Status, Field::User, Field::Password, Field::KeyPass, Field::Code, Field::Submit];

    /// The field id LogonUI uses.
    pub fn id(self) -> u32 {
        self as u32
    }

    /// The field of `id`.
    pub fn from_id(id: u32) -> Option<Field> {
        Field::ALL.get(usize::try_from(id).ok()?).copied()
    }

    /// The label of an input field (`None`: no label of its own).
    pub fn label(self) -> Option<Text> {
        match self {
            Field::User => Some(Text::Username),
            Field::Password => Some(Text::Password),
            Field::KeyPass => Some(Text::KeyPassword),
            Field::Code => Some(Text::Code),
            // The arrow's tooltip; in the Connected and OtherRunning phases the status line says it disconnects.
            Field::Submit => Some(Text::Connect),
            Field::Title | Field::Status => None,
        }
    }
}

/// Where a tile is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TilePhase {
    /// Fields to fill in, then Connect.
    Ready,
    /// This config's connection runs (from the list, or connected now): Disconnect.
    Connected,
    /// Another config's connection runs, or this config's is not up yet: Disconnect.
    OtherRunning,
    /// The server asks for a code; the next `Connect` sends it.
    NeedsCode {
        /// Whether the server lets the code be shown (not applied on the sign-in screen, plan R12).
        echo: bool,
        /// The server's prompt (may be empty).
        text: String,
        /// Why the last code was not taken (shown before the prompt; the next `Connect` sends a new one).
        refused: Option<String>,
    },
    /// The attempt failed (the service's reason, already translated).
    Failed(String),
    /// The attempt took longer than [`ATTEMPT_LIMIT`] and was taken down.
    TimedOut,
    /// The user cancelled the attempt.
    Cancelled,
    /// The tile took the running connection down.
    Disconnected,
}

/// What `Connect` does first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// `prelogon-up` with the typed values.
    Up,
    /// `prelogon-respond` with the typed code.
    Respond,
    /// `prelogon-down`.
    Down,
}

/// What `Connect` does after a status answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Poll again after [`POLL`].
    Wait,
    /// Return from `Connect` in this phase.
    Finish(TilePhase),
    /// Send `prelogon-down`, then return in this phase.
    TakeDown(TilePhase),
}

/// Where this `Connect`'s own `prelogon-up` is (the status does not say whose attempt it reports).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpProgress {
    /// It answered success, or this `Connect` sent a code instead: the status is this attempt's.
    Settled,
    /// No answer yet: the record may still be another attempt's.
    Pending,
    /// It failed or was refused (the reason; nothing of it runs).
    Refused(String),
}

/// One config's tile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tile {
    /// The config as `prelogon-list` gave it.
    pub config: ListedConfig,
    /// Where the tile is.
    pub phase: TilePhase,
    /// `Connect` time spent in this attempt so far (paused while the user types a code).
    pub spent: Duration,
}

impl Tile {
    /// A tile for `config`; `active`: the list's running connection (file id, phase word).
    ///
    /// This config's connection is `Connected` only when it is up; one still starting (or waiting for a code) is
    /// "running" like another config's.
    pub fn new(config: ListedConfig, active: Option<&(String, String)>) -> Tile {
        let phase = match active {
            Some((id, word)) if word != "failed" && word != "idle" => {
                if *id == config.file_id && word == "connected" {
                    TilePhase::Connected
                } else {
                    TilePhase::OtherRunning
                }
            }
            _ => TilePhase::Ready,
        };
        Tile { config, phase, spent: Duration::ZERO }
    }

    fn needs(&self, kind: FieldKind) -> bool {
        self.config.fields.contains(&kind)
    }

    /// Whether the selected tile shows `field`.
    pub fn shown(&self, field: Field) -> bool {
        let entering = matches!(
            self.phase,
            TilePhase::Ready
                | TilePhase::Failed(_)
                | TilePhase::TimedOut
                | TilePhase::Cancelled
                | TilePhase::Disconnected
        );
        match field {
            Field::Title | Field::Status | Field::Submit => true,
            Field::User => entering && self.needs(FieldKind::User),
            Field::Password => entering && self.needs(FieldKind::Password),
            Field::KeyPass => entering && self.needs(FieldKind::KeyPass),
            Field::Code => match self.phase {
                TilePhase::NeedsCode { .. } => true,
                _ => entering && self.needs(FieldKind::Code),
            },
        }
    }

    /// What the next `Connect` does.
    pub fn entry(&self) -> Entry {
        match self.phase {
            TilePhase::Connected | TilePhase::OtherRunning => Entry::Down,
            TilePhase::NeedsCode { .. } => Entry::Respond,
            _ => Entry::Up,
        }
    }

    /// The status line above the submit button (it also carries the challenge's text: the code field's label is
    /// the provider's, the same for every tile).
    pub fn status_text(&self, lang: Lang) -> String {
        let press = text(Text::PressToDisconnect, lang);
        match &self.phase {
            TilePhase::Ready => self.config.challenge.as_ref().map(|(_, t)| t.clone()).unwrap_or_default(),
            TilePhase::Connected => format!("{} {press}", text(Text::Connected, lang)),
            TilePhase::OtherRunning => format!("{}. {press}", text(Text::AlreadyRunning, lang)),
            TilePhase::NeedsCode { text: t, refused, .. } => {
                let prompt = if t.is_empty() { text(Text::ServerAsksForCode, lang) } else { t.as_str() };
                match refused {
                    Some(why) => format!("{why}. {prompt}"),
                    None => prompt.to_string(),
                }
            }
            TilePhase::Failed(reason) => reason.clone(),
            TilePhase::TimedOut => text(Text::TimedOut, lang).to_string(),
            TilePhase::Cancelled => text(Text::Cancelled, lang).to_string(),
            TilePhase::Disconnected => text(Text::Disconnected, lang).to_string(),
        }
    }

    /// What `Connect` does, rechecked against a fresh `prelogon-list` (`None`: the service did not answer): the
    /// tile's phase may be stale (another tile connected meanwhile). `Err`: the phase to show instead; nothing is
    /// sent, so a press never takes down a connection the tile did not show.
    pub fn recheck(&self, listing: Option<&Listing>, lang: Lang) -> Result<Entry, TilePhase> {
        let Some(listing) = listing else {
            let unavailable = text(Text::ServiceUnavailable, lang).to_string();
            return Err(match &self.phase {
                TilePhase::NeedsCode { echo, text, .. } => {
                    TilePhase::NeedsCode { echo: *echo, text: text.clone(), refused: Some(unavailable) }
                }
                _ => TilePhase::Failed(unavailable),
            });
        };
        let active = listing.active.as_ref();
        if let TilePhase::NeedsCode { .. } = self.phase {
            // This config's connection still waits for the code.
            return match active {
                Some((id, word)) if *id == self.config.file_id && word == "needs-response" => Ok(Entry::Respond),
                _ => Err(Tile::new(self.config.clone(), active).phase),
            };
        }
        let fresh = Tile::new(self.config.clone(), active);
        if fresh.entry() == self.entry() { Ok(self.entry()) } else { Err(fresh.phase) }
    }

    /// The service did not take the code (`why`): the prompt stays, with the reason before it.
    pub fn code_refused(&mut self, why: String) {
        if let TilePhase::NeedsCode { refused, .. } = &mut self.phase {
            *refused = Some(why);
        }
    }

    /// The input field that gets the keyboard focus: the first one shown.
    pub fn focused(&self) -> Option<Field> {
        [Field::User, Field::Password, Field::KeyPass, Field::Code].into_iter().find(|f| self.shown(*f))
    }

    /// The field the submit arrow sits next to (`GetSubmitButtonValue`, `SetFieldSubmitButton`): the last input
    /// field shown (the code when there is one, else the password or the key password), or the status line when
    /// no input field is shown (connected, another config runs, a config without credentials). Never a hidden
    /// field: LogonUI would not show the arrow.
    pub fn submit_adjacent(&self) -> Field {
        [Field::Code, Field::KeyPass, Field::Password, Field::User]
            .into_iter()
            .find(|f| self.shown(*f))
            .unwrap_or(Field::Status)
    }

    /// LogonUI may leave the tiles (`GetSerialization` answers "finished").
    pub fn finished(&self) -> bool {
        self.phase == TilePhase::Connected
    }
}

/// The loop's decision for one status answer, after `spent` of `Connect` time; `cancelled`: `QueryContinue` said
/// stop.
pub fn decide(status: &Status, spent: Duration, cancelled: bool) -> Decision {
    match status {
        Status::Connected => Decision::Finish(TilePhase::Connected),
        Status::NeedsResponse { echo, text } => {
            Decision::Finish(TilePhase::NeedsCode { echo: *echo, text: text.clone(), refused: None })
        }
        Status::Failed(reason) => Decision::TakeDown(TilePhase::Failed(reason.clone())),
        Status::Idle | Status::Connecting if cancelled => Decision::TakeDown(TilePhase::Cancelled),
        Status::Idle | Status::Connecting if spent >= ATTEMPT_LIMIT => Decision::TakeDown(TilePhase::TimedOut),
        Status::Idle | Status::Connecting => Decision::Wait,
    }
}

/// [`decide`] for a `Connect` with its own `prelogon-up` in flight: a refused up ends the attempt as failed and
/// takes nothing down (the running connection may be another tile's); while the up has not answered, "connected"
/// and "failed" may be another attempt's record, so the loop waits for the up's own answer.
pub fn decide_with_up(up: &UpProgress, status: &Status, spent: Duration, cancelled: bool) -> Decision {
    match (up, status) {
        (UpProgress::Refused(reason), _) => Decision::Finish(TilePhase::Failed(reason.clone())),
        (UpProgress::Pending, Status::Connected | Status::Failed(_)) => decide(&Status::Connecting, spent, cancelled),
        _ => decide(status, spent, cancelled),
    }
}

/// The info tile's reason (plan R21): `None` when the list has configs or nothing at all (no tile); `Some("")`
/// when the service could not be asked (the caller shows "The WinVPN Service is not available").
pub fn info_tile_needed(listing: Option<&Listing>) -> Option<String> {
    match listing {
        None => Some(String::new()),
        Some(l) => l.problem.clone(),
    }
}

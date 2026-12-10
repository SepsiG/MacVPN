//! The tiles' fields and the connect loop's decisions (plan R8, R12, R18, R21).
#![allow(non_snake_case)]

use WinVPNPLAP::texts::text;
use WinVPNPLAP::texts::{Lang, Text};
use WinVPNPLAP::tile::{
    ATTEMPT_LIMIT, Decision, Entry, Field, Tile, TilePhase, UpProgress, decide, decide_with_up, info_tile_needed,
};
use WinVPNPLAP::wire::{FieldKind, ListedConfig, Listing, Status};
use std::time::Duration;

fn config(id: &str, fields: Vec<FieldKind>) -> ListedConfig {
    ListedConfig { file_id: id.into(), name: "Office".into(), fields, challenge: None }
}

const A: &str = "0123456789abcdef";
const B: &str = "fedcba9876543210";

#[test]
fn a_tile_shows_the_fields_its_config_needs() {
    let t = Tile::new(config(A, vec![FieldKind::User, FieldKind::Password]), None);
    assert!(t.shown(Field::Title) && t.shown(Field::Status) && t.shown(Field::Submit));
    assert!(t.shown(Field::User) && t.shown(Field::Password));
    assert!(!t.shown(Field::KeyPass) && !t.shown(Field::Code));
    assert_eq!(t.entry(), Entry::Up);
    assert_eq!(Field::Submit.label(), Some(Text::Connect));
}

#[test]
fn a_static_challenge_shows_its_text_above_the_code_field() {
    let mut c = config(A, vec![FieldKind::User, FieldKind::Password, FieldKind::Code]);
    c.challenge = Some((true, "Token code".into()));
    let t = Tile::new(c, None);
    assert!(t.shown(Field::Code));
    assert_eq!(t.status_text(Lang::En), "Token code");
}

#[test]
fn a_server_challenge_shows_only_the_code_field() {
    let mut t = Tile::new(config(A, vec![FieldKind::User, FieldKind::Password]), None);
    t.phase = TilePhase::NeedsCode { echo: false, text: "Enter the code".into(), refused: None };
    assert!(t.shown(Field::Code));
    assert!(!t.shown(Field::User) && !t.shown(Field::Password));
    assert_eq!(t.entry(), Entry::Respond);
    assert_eq!(t.status_text(Lang::En), "Enter the code");
}

#[test]
fn the_running_config_offers_disconnect_and_another_config_says_one_runs() {
    let active = (A.to_string(), "connected".to_string());
    let mine = Tile::new(config(A, vec![FieldKind::User]), Some(&active));
    assert_eq!(mine.phase, TilePhase::Connected);
    assert_eq!(mine.entry(), Entry::Down);
    assert!(!mine.shown(Field::User));
    assert_eq!(
        mine.status_text(Lang::En),
        "Connected. You can sign in to Windows now. Press the arrow to disconnect it."
    );
    let other = Tile::new(config(B, vec![FieldKind::User]), Some(&active));
    assert_eq!(other.phase, TilePhase::OtherRunning);
    assert_eq!(other.entry(), Entry::Down);
    assert_eq!(
        other.status_text(Lang::En),
        "A pre-logon connection is already running. Press the arrow to disconnect it."
    );
    // This config's attempt still starting (LogonUI came back while it runs) is running, but not connected.
    let starting = (A.to_string(), "connecting".to_string());
    assert_eq!(Tile::new(config(A, vec![]), Some(&starting)).phase, TilePhase::OtherRunning);
    // A failed leftover is not "running".
    let failed = (A.to_string(), "failed".to_string());
    assert_eq!(Tile::new(config(B, vec![]), Some(&failed)).phase, TilePhase::Ready);
}

#[test]
fn the_loop_waits_finishes_or_takes_down() {
    let s = Duration::from_secs(1);
    assert_eq!(decide(&Status::Connecting, s, false), Decision::Wait);
    assert_eq!(decide(&Status::Idle, s, false), Decision::Wait);
    assert_eq!(decide(&Status::Connected, s, false), Decision::Finish(TilePhase::Connected));
    assert_eq!(
        decide(&Status::NeedsResponse { echo: true, text: "Code".into() }, s, false),
        Decision::Finish(TilePhase::NeedsCode { echo: true, text: "Code".into(), refused: None })
    );
    assert_eq!(
        decide(&Status::Failed("AUTH_FAILED".into()), s, false),
        Decision::TakeDown(TilePhase::Failed("AUTH_FAILED".into()))
    );
    assert_eq!(decide(&Status::Connecting, s, true), Decision::TakeDown(TilePhase::Cancelled));
    assert_eq!(decide(&Status::Connecting, ATTEMPT_LIMIT, false), Decision::TakeDown(TilePhase::TimedOut));
    // Connected wins over a limit reached in the same poll.
    assert_eq!(decide(&Status::Connected, ATTEMPT_LIMIT, false), Decision::Finish(TilePhase::Connected));
}

#[test]
fn texts_of_the_outcomes() {
    let t = |phase| Tile { phase, ..Tile::new(config(A, vec![]), None) };
    assert_eq!(
        t(TilePhase::Connected).status_text(Lang::Hu),
        format!("{} {}", text(Text::Connected, Lang::Hu), text(Text::PressToDisconnect, Lang::Hu))
    );
    assert_eq!(t(TilePhase::TimedOut).status_text(Lang::En), "The connection attempt timed out");
    assert_eq!(t(TilePhase::Cancelled).status_text(Lang::En), "Cancelled");
    assert_eq!(t(TilePhase::Failed("Wrong password".into())).status_text(Lang::En), "Wrong password");
    assert_eq!(t(TilePhase::Disconnected).status_text(Lang::En), "The pre-logon connection was disconnected");
    assert!(t(TilePhase::Connected).finished());
    assert!(!t(TilePhase::Failed(String::new())).finished());
}

#[test]
fn an_info_tile_only_for_problems() {
    let empty = Listing::default();
    assert_eq!(info_tile_needed(Some(&empty)), None);
    let problem = Listing { problem: Some("Unsafe".into()), ..Listing::default() };
    assert_eq!(info_tile_needed(Some(&problem)), Some("Unsafe".to_string()));
    assert_eq!(info_tile_needed(None), Some(String::new()));
}

fn listing(active: Option<(&str, &str)>) -> Listing {
    Listing { active: active.map(|(id, w)| (id.to_string(), w.to_string())), ..Listing::default() }
}

#[test]
fn connect_acts_only_when_the_fresh_list_agrees_with_the_tile() {
    let ready = Tile::new(config(A, vec![FieldKind::User]), None);
    assert_eq!(ready.recheck(Some(&listing(None)), Lang::En), Ok(Entry::Up));
    // Another config connected since the tile was built: show it, never take it down unasked.
    assert_eq!(ready.recheck(Some(&listing(Some((B, "connected")))), Lang::En), Err(TilePhase::OtherRunning));
    // A failed leftover does not block an up.
    assert_eq!(ready.recheck(Some(&listing(Some((B, "failed")))), Lang::En), Ok(Entry::Up));
    let connected = Tile::new(config(A, vec![]), Some(&(A.to_string(), "connected".to_string())));
    assert_eq!(connected.recheck(Some(&listing(Some((A, "connected")))), Lang::En), Ok(Entry::Down));
    // It dropped meanwhile: the tile is ready again.
    assert_eq!(connected.recheck(Some(&listing(None)), Lang::En), Err(TilePhase::Ready));
    let other = Tile::new(config(B, vec![]), Some(&(A.to_string(), "connected".to_string())));
    assert_eq!(other.recheck(Some(&listing(Some((A, "connecting")))), Lang::En), Ok(Entry::Down));
    let mut code = Tile::new(config(A, vec![]), None);
    code.phase = TilePhase::NeedsCode { echo: false, text: "Code".into(), refused: None };
    assert_eq!(code.recheck(Some(&listing(Some((A, "needs-response")))), Lang::En), Ok(Entry::Respond));
    assert_eq!(code.recheck(Some(&listing(None)), Lang::En), Err(TilePhase::Ready));
    // No list: nothing is sent; a code prompt stays.
    let unavailable = text(Text::ServiceUnavailable, Lang::En).to_string();
    assert_eq!(ready.recheck(None, Lang::En), Err(TilePhase::Failed(unavailable.clone())));
    assert_eq!(
        code.recheck(None, Lang::En),
        Err(TilePhase::NeedsCode { echo: false, text: "Code".into(), refused: Some(unavailable) })
    );
}

#[test]
fn a_refused_up_finishes_without_taking_anything_down() {
    let s = Duration::from_secs(1);
    let refused = UpProgress::Refused("A pre-logon connection is already running".into());
    // Whatever the status says: it may be another attempt's.
    for status in [Status::Connected, Status::Connecting, Status::Failed("x".into())] {
        assert_eq!(
            decide_with_up(&refused, &status, s, false),
            Decision::Finish(TilePhase::Failed("A pre-logon connection is already running".into()))
        );
    }
}

#[test]
fn while_the_up_runs_connected_or_failed_waits_for_its_answer() {
    let s = Duration::from_secs(1);
    let pending = UpProgress::Pending;
    assert_eq!(decide_with_up(&pending, &Status::Connected, s, false), Decision::Wait);
    assert_eq!(decide_with_up(&pending, &Status::Failed("old".into()), s, false), Decision::Wait);
    assert_eq!(decide_with_up(&pending, &Status::Connecting, s, false), Decision::Wait);
    assert_eq!(
        decide_with_up(&pending, &Status::NeedsResponse { echo: false, text: "Code".into() }, s, false),
        Decision::Finish(TilePhase::NeedsCode { echo: false, text: "Code".into(), refused: None })
    );
    // The user's cancel and the limit still take this attempt down.
    assert_eq!(decide_with_up(&pending, &Status::Connected, s, true), Decision::TakeDown(TilePhase::Cancelled));
    assert_eq!(
        decide_with_up(&pending, &Status::Failed("old".into()), ATTEMPT_LIMIT, false),
        Decision::TakeDown(TilePhase::TimedOut)
    );
    // Once the up answered, the status is this attempt's.
    let settled = UpProgress::Settled;
    assert_eq!(decide_with_up(&settled, &Status::Connected, s, false), Decision::Finish(TilePhase::Connected));
    assert_eq!(
        decide_with_up(&settled, &Status::Failed("AUTH_FAILED".into()), s, false),
        Decision::TakeDown(TilePhase::Failed("AUTH_FAILED".into()))
    );
}

#[test]
fn a_refused_code_keeps_the_prompt_and_shows_why() {
    let mut t = Tile::new(config(A, vec![FieldKind::User]), None);
    t.phase = TilePhase::NeedsCode { echo: false, text: "Enter the code".into(), refused: None };
    t.code_refused("Invalid input".into());
    assert_eq!(t.entry(), Entry::Respond);
    assert!(t.shown(Field::Code));
    assert_eq!(t.status_text(Lang::En), "Invalid input. Enter the code");
    // A second refusal replaces the first.
    t.code_refused(text(Text::FillInEveryField, Lang::En).into());
    assert_eq!(t.status_text(Lang::En), "Fill in every field. Enter the code");
}

#[test]
fn the_first_shown_input_field_gets_the_focus() {
    let t = Tile::new(config(A, vec![FieldKind::User, FieldKind::Password]), None);
    assert_eq!(t.focused(), Some(Field::User));
    let key_only = Tile::new(config(A, vec![FieldKind::KeyPass]), None);
    assert_eq!(key_only.focused(), Some(Field::KeyPass));
    let mut code = Tile::new(config(A, vec![FieldKind::User]), None);
    code.phase = TilePhase::NeedsCode { echo: false, text: String::new(), refused: None };
    assert_eq!(code.focused(), Some(Field::Code));
    let connected = Tile::new(config(A, vec![FieldKind::User]), Some(&(A.to_string(), "connected".to_string())));
    assert_eq!(connected.focused(), None);
}

#[test]
fn the_arrow_sits_next_to_the_last_shown_input_field() {
    // A static challenge: the code field (below the password), never the challenge text in the status line.
    let mut c = config(A, vec![FieldKind::User, FieldKind::Password, FieldKind::Code]);
    c.challenge = Some((true, "Token code".into()));
    let t = Tile::new(c, None);
    assert_eq!(t.submit_adjacent(), Field::Code);
    // Without one: the password field, or the key password when that is the last.
    let t = Tile::new(config(A, vec![FieldKind::User, FieldKind::Password]), None);
    assert_eq!(t.submit_adjacent(), Field::Password);
    let t = Tile::new(config(A, vec![FieldKind::User, FieldKind::Password, FieldKind::KeyPass]), None);
    assert_eq!(t.submit_adjacent(), Field::KeyPass);
    // After a failure the same fields are back.
    let mut failed = Tile::new(config(A, vec![FieldKind::User, FieldKind::Password]), None);
    failed.phase = TilePhase::Failed("AUTH_FAILED".into());
    assert_eq!(failed.submit_adjacent(), Field::Password);
    // The server's challenge shows only the code field.
    let mut code = Tile::new(config(A, vec![FieldKind::User, FieldKind::Password]), None);
    code.phase = TilePhase::NeedsCode { echo: false, text: String::new(), refused: None };
    assert_eq!(code.submit_adjacent(), Field::Code);
    // No input field (connected, another config runs, a config without credentials): the status line, which then
    // says "press the arrow to disconnect" (or is the only text).
    let active = (A.to_string(), "connected".to_string());
    assert_eq!(Tile::new(config(A, vec![FieldKind::User]), Some(&active)).submit_adjacent(), Field::Status);
    assert_eq!(Tile::new(config(B, vec![FieldKind::User]), Some(&active)).submit_adjacent(), Field::Status);
    assert_eq!(Tile::new(config(A, vec![]), None).submit_adjacent(), Field::Status);
    // Whatever it names is shown.
    for t in [Tile::new(config(A, vec![FieldKind::Password]), None), Tile::new(config(A, vec![]), None)] {
        assert!(t.shown(t.submit_adjacent()));
    }
}

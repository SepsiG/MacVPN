//! WinVPN's pre-logon access provider (spec `2026-12-09-win-prelogon-design.md`, 3.1): LogonUI loads this DLL as
//! SYSTEM on the Windows sign-in screen ("Network sign-in"); it shows one tile per pre-logon config and drives the
//! WinVPN Service's `prelogon-*` requests. The pure parts ([`texts`], [`wire`], [`tile`]) build and are tested on
//! every OS; the pipe client (`client`) and the COM server (`com`) are Windows only.
//!
//! The DLL must never stop anyone from signing in: every COM entry point catches panics, only `Connect` waits
//! (with timeouts, on worker threads), and every failure becomes a text on the tile.
#![allow(non_snake_case)]

pub mod texts;
pub mod tile;
pub mod wire;

#[cfg(windows)]
pub mod client;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod com;

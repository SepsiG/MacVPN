//! The provider in-process, as LogonUI drives it, over the debug console service (`--fake-openvpn`,
//! `--prelogon-dir`). Needs `mvpn.exe` next to the test binary's folder: run
//! `cargo build -p macvpn-helper --bin mvpn` first (the commands in the plan do).
#![cfg(all(windows, debug_assertions))]
#![allow(non_snake_case)]
// COM calls into the provider, as LogonUI makes them.
#![allow(unsafe_code)]

use WinVPNPLAP::com::{CLSID_PROVIDER, DllGetClassObject};
use WinVPNPLAP::texts::{Lang, Text, text};
use WinVPNPLAP::tile::Field;
use WinVPNPLAP::wire::Status;
use macvpn_winsys::file::{self, Protection};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use windows::Win32::Foundation::*;
use windows::Win32::Globalization::GetUserDefaultUILanguage;
use windows::Win32::System::Com::*;
use windows::Win32::UI::Shell::*;
use windows::core::*;

const BASE: &str = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nnobind\nauth-user-pass\n";

struct Console {
    child: Child,
    pipe: String,
    dirs: [PathBuf; 2],
}

impl Console {
    fn start() -> Console {
        Console::start_on(uuid::Uuid::new_v4())
    }

    /// The console on `\\.\pipe\WinVPN-test-<id>`.
    fn start_on(id: uuid::Uuid) -> Console {
        // In ProgramData, as the real folder (and as helper/tests/prelogon_console.rs): the temp folder's profile
        // folders may grant another account full control, which the folder's ancestor rule rightly refuses.
        let base = macvpn_winsys::known::program_data().unwrap().join(format!("winvpn-plap-host-{id}"));
        let dir = base.join("WinVPN-Managed").join("prelogon");
        for d in [&base, &base.join("WinVPN-Managed"), &dir] {
            file::create_dir(d, Some(Protection::Private)).unwrap();
        }
        std::fs::write(dir.join("Office.ovpn"), format!("# winvpn-fake: userpass\n{BASE}")).unwrap();
        std::fs::write(dir.join("Mfa.ovpn"), format!("# winvpn-fake: crv1\n{BASE}")).unwrap();
        std::fs::write(dir.join("Slow.ovpn"), format!("# winvpn-fake: hang\n{BASE}")).unwrap();
        let pipe = format!(r"\\.\pipe\WinVPN-test-{id}");
        let data = std::env::temp_dir().join(format!("winvpn-plap-data-{id}"));
        let mvpn = std::env::current_exe().unwrap().parent().unwrap().parent().unwrap().join("mvpn.exe");
        let mut child = Command::new(&mvpn)
            .args(["console", "--pipe", &pipe, "--data", data.to_str().unwrap(), "--fake-openvpn"])
            .args(["--prelogon-dir", dir.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{} (cargo build -p macvpn-helper --bin mvpn first): {e}", mvpn.display()));
        let mut first = String::new();
        BufReader::new(child.stdout.as_mut().unwrap()).read_line(&mut first).unwrap();
        assert_eq!(first.trim(), "ready");
        Console { child, pipe, dirs: [base, data] }
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
        for d in &self.dirs {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

#[implement(ICredentialProviderEvents)]
struct Events(Mutex<Sender<usize>>);

impl ICredentialProviderEvents_Impl for Events_Impl {
    fn CredentialsChanged(&self, context: usize) -> Result<()> {
        let _ = self.0.lock().unwrap().send(context);
        Ok(())
    }
}

/// Records the status line LogonUI would show, and the field the arrow was last moved next to.
#[implement(ICredentialProviderCredentialEvents)]
struct TileEvents(Arc<Mutex<Vec<String>>>, Arrow);

impl ICredentialProviderCredentialEvents_Impl for TileEvents_Impl {
    fn SetFieldState(
        &self,
        _: Ref<ICredentialProviderCredential>,
        _: u32,
        _: CREDENTIAL_PROVIDER_FIELD_STATE,
    ) -> Result<()> {
        Ok(())
    }
    fn SetFieldInteractiveState(
        &self,
        _: Ref<ICredentialProviderCredential>,
        _: u32,
        _: CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    ) -> Result<()> {
        Ok(())
    }
    fn SetFieldString(&self, _: Ref<ICredentialProviderCredential>, id: u32, text: &PCWSTR) -> Result<()> {
        if id == Field::Status.id() {
            // SAFETY: LogonUI's contract: a NUL-terminated string alive across the call.
            self.0.lock().unwrap().push(unsafe { text.to_string() }.unwrap_or_default());
        }
        Ok(())
    }
    fn SetFieldCheckbox(&self, _: Ref<ICredentialProviderCredential>, _: u32, _: BOOL, _: &PCWSTR) -> Result<()> {
        Ok(())
    }
    fn SetFieldBitmap(&self, _: Ref<ICredentialProviderCredential>, _: u32, _: HBITMAP) -> Result<()> {
        Ok(())
    }
    fn SetFieldComboBoxSelectedItem(&self, _: Ref<ICredentialProviderCredential>, _: u32, _: u32) -> Result<()> {
        Ok(())
    }
    fn DeleteFieldComboBoxItem(&self, _: Ref<ICredentialProviderCredential>, _: u32, _: u32) -> Result<()> {
        Ok(())
    }
    fn AppendFieldComboBoxItem(&self, _: Ref<ICredentialProviderCredential>, _: u32, _: &PCWSTR) -> Result<()> {
        Ok(())
    }
    fn SetFieldSubmitButton(&self, _: Ref<ICredentialProviderCredential>, id: u32, adjacent: u32) -> Result<()> {
        assert_eq!(id, Field::Submit.id());
        *self.1.lock().unwrap() = Some(adjacent);
        Ok(())
    }
    fn OnCreatingWindow(&self) -> Result<HWND> {
        Ok(HWND::default())
    }
}

/// `QueryContinue` answers "go on" for `polls` calls, then "stop" (the user pressed Cancel).
#[implement(IQueryContinueWithStatus)]
struct Query(Mutex<u32>);

impl IQueryContinue_Impl for Query_Impl {
    fn QueryContinue(&self) -> Result<()> {
        let mut left = self.0.lock().unwrap();
        if *left == 0 {
            return Err(Error::from_hresult(S_FALSE));
        }
        *left -= 1;
        Ok(())
    }
}

impl IQueryContinueWithStatus_Impl for Query_Impl {
    fn SetStatusMessage(&self, _: &PCWSTR) -> Result<()> {
        Ok(())
    }
}

use windows::Win32::Graphics::Gdi::HBITMAP;

/// The DLL's test pipe is one per process: the tests take turns (CI runs them on parallel threads).
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn turn() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Host {
    provider: ICredentialProvider,
    _console: Console,
    _events: ICredentialProviderEvents,
    _turn: MutexGuard<'static, ()>,
}

fn host() -> Host {
    let turn = turn();
    let console = Console::start();
    let (provider, events) = provider_on(&console.pipe);
    Host { provider, _console: console, _events: events, _turn: turn }
}

/// The provider as LogonUI sets it up, pointed at `pipe`; returns once its list arrived. The caller holds a
/// [`turn`].
fn provider_on(pipe: &str) -> (ICredentialProvider, ICredentialProviderEvents) {
    assert!(WinVPNPLAP::client::use_test_pipe(pipe));
    let (provider, events, changed) = advised_provider();
    assert_eq!(changed.recv_timeout(Duration::from_secs(10)), Ok(42), "the list never arrived");
    (provider, events)
}

/// The provider after `SetUsageScenario` and `Advise`; the receiver gets every `CredentialsChanged`'s context.
fn advised_provider() -> (ICredentialProvider, ICredentialProviderEvents, mpsc::Receiver<usize>) {
    // SAFETY: once per test thread, balanced by the process exit.
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.ok().unwrap();
    let mut factory: *mut std::ffi::c_void = std::ptr::null_mut();
    // SAFETY: valid pointers to a GUID, an IID and an out pointer.
    let hr = unsafe { DllGetClassObject(&CLSID_PROVIDER, &IClassFactory::IID, &mut factory) };
    assert_eq!(hr, S_OK);
    // SAFETY: DllGetClassObject returned an IClassFactory with one reference, now owned here.
    let factory = unsafe { IClassFactory::from_raw(factory) };
    // SAFETY: no aggregation; the IID matches the type.
    let provider: ICredentialProvider = unsafe { factory.CreateInstance(None) }.unwrap();
    let (tx, rx) = mpsc::channel();
    let events: ICredentialProviderEvents = Events(Mutex::new(tx)).into();
    // SAFETY: plain COM calls on this STA.
    unsafe {
        provider.SetUsageScenario(CPUS_PLAP, 0).unwrap();
        provider.Advise(&events, 42).unwrap();
    }
    (provider, events, rx)
}

/// The display language the provider follows (the test machine may be Hungarian).
fn lang() -> Lang {
    // SAFETY: no arguments.
    Lang::from_langid(unsafe { GetUserDefaultUILanguage() })
}

fn text_of(t: Text) -> &'static str {
    text(t, lang())
}

/// LogonUI asks for the count before it asks for a tile.
fn tiles(p: &ICredentialProvider) -> u32 {
    let (mut count, mut default, mut auto) = (0u32, 0u32, BOOL(0));
    // SAFETY: valid out pointers.
    unsafe { p.GetCredentialCount(&mut count, &mut default, &mut auto) }.unwrap();
    assert_eq!((default, auto), (CREDENTIAL_PROVIDER_NO_DEFAULT, FALSE));
    count
}

fn tile(p: &ICredentialProvider, index: u32) -> (ICredentialProviderCredential, Arc<Mutex<Vec<String>>>) {
    let (c, seen, _) = tile_with_arrow(p, index);
    (c, seen)
}

/// The field id the arrow was last moved next to (`SetFieldSubmitButton`).
type Arrow = Arc<Mutex<Option<u32>>>;

/// [`tile`] with the field the arrow was last moved next to.
fn tile_with_arrow(
    p: &ICredentialProvider,
    index: u32,
) -> (ICredentialProviderCredential, Arc<Mutex<Vec<String>>>, Arrow) {
    // SAFETY: an index below the count.
    let c = unsafe { p.GetCredentialAt(index) }.unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let arrow = Arc::new(Mutex::new(None));
    let events: ICredentialProviderCredentialEvents = TileEvents(seen.clone(), arrow.clone()).into();
    // SAFETY: plain COM call.
    unsafe { c.Advise(&events) }.unwrap();
    (c, seen, arrow)
}

/// The field `GetSubmitButtonValue` puts the arrow next to.
fn arrow_next_to(c: &ICredentialProviderCredential) -> u32 {
    // SAFETY: plain COM call.
    unsafe { c.GetSubmitButtonValue(Field::Submit.id()) }.unwrap()
}

fn title(c: &ICredentialProviderCredential) -> String {
    // SAFETY: the provider returns a CoTaskMem string, freed here.
    unsafe {
        let s = c.GetStringValue(Field::Title.id()).unwrap();
        let out = s.to_string().unwrap();
        CoTaskMemFree(Some(s.0.cast()));
        out
    }
}

fn set(c: &ICredentialProviderCredential, field: Field, value: &str) {
    // SAFETY: a NUL-terminated string alive across the call.
    unsafe { c.SetStringValue(field.id(), &HSTRING::from(value)) }.unwrap();
}

fn connect(c: &ICredentialProviderCredential, polls: u32) {
    let connectable: IConnectableCredentialProviderCredential = c.cast().unwrap();
    let query: IQueryContinueWithStatus = Query(Mutex::new(polls)).into();
    // SAFETY: plain COM call; it blocks like LogonUI's.
    unsafe { connectable.Connect(&query) }.unwrap();
}

fn serialization(c: &ICredentialProviderCredential) -> (CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE, String) {
    let mut response = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    let mut cs = CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION::default();
    let mut text = PWSTR::null();
    let mut icon = CPSI_NONE;
    // SAFETY: valid out pointers; the text is CoTaskMem, freed here.
    unsafe {
        c.GetSerialization(&mut response, &mut cs, &mut text, &mut icon).unwrap();
        let t = if text.is_null() { String::new() } else { text.to_string().unwrap() };
        if !text.is_null() {
            CoTaskMemFree(Some(text.0.cast()));
        }
        (response, t)
    }
}

#[test]
fn a_tile_per_config_then_connect_and_disconnect() {
    let h = host();
    assert_eq!(tiles(&h.provider), 3);
    let (office, _) = tile(&h.provider, 1);
    assert_eq!(title(&office), "Office");
    set(&office, Field::User, "alice");
    set(&office, Field::Password, "pw");
    connect(&office, u32::MAX);
    assert_eq!(serialization(&office).0, CPGSR_NO_CREDENTIAL_FINISHED);
    // Pressing the arrow again disconnects.
    connect(&office, u32::MAX);
    let (response, text) = serialization(&office);
    assert_eq!((response, text.as_str()), (CPGSR_NO_CREDENTIAL_NOT_FINISHED, text_of(Text::Disconnected)));
}

#[test]
fn a_server_challenge_asks_for_the_code_then_connects() {
    let h = host();
    assert_eq!(tiles(&h.provider), 3);
    let (mfa, seen, arrow) = tile_with_arrow(&h.provider, 0);
    assert_eq!(title(&mfa), "Mfa");
    assert_eq!(arrow_next_to(&mfa), Field::Password.id());
    set(&mfa, Field::User, "alice");
    set(&mfa, Field::Password, "pw");
    connect(&mfa, u32::MAX);
    let (response, text) = serialization(&mfa);
    assert_eq!((response, text.as_str()), (CPGSR_NO_CREDENTIAL_NOT_FINISHED, "Enter the code"));
    assert_eq!(seen.lock().unwrap().last().map(String::as_str), Some("Enter the code"));
    // Only the code field is shown now: the arrow moves next to it.
    assert_eq!(*arrow.lock().unwrap(), Some(Field::Code.id()));
    assert_eq!(arrow_next_to(&mfa), Field::Code.id());
    set(&mfa, Field::Code, "123456");
    connect(&mfa, u32::MAX);
    assert_eq!(serialization(&mfa).0, CPGSR_NO_CREDENTIAL_FINISHED);
    // Connected: no input field is left, the arrow (disconnect) sits next to the status line.
    assert_eq!(*arrow.lock().unwrap(), Some(Field::Status.id()));
}

#[test]
fn cancel_takes_the_attempt_down() {
    let h = host();
    assert_eq!(tiles(&h.provider), 3);
    let (slow, _) = tile(&h.provider, 2);
    assert_eq!(title(&slow), "Slow");
    set(&slow, Field::User, "alice");
    set(&slow, Field::Password, "pw");
    connect(&slow, 2);
    let (response, text) = serialization(&slow);
    assert_eq!((response, text.as_str()), (CPGSR_NO_CREDENTIAL_NOT_FINISHED, text_of(Text::Cancelled)));
}

#[test]
fn an_unreachable_service_shows_one_info_tile_without_a_submit_button() {
    let _turn = turn();
    let (provider, _events) = provider_on(&format!(r"\\.\pipe\WinVPN-test-{}", uuid::Uuid::new_v4()));
    assert_eq!(tiles(&provider), 1);
    let (info, _) = tile(&provider, 0);
    assert_eq!(title(&info), text_of(Text::Title));
    let (mut state, mut interactive) = (CPFS_HIDDEN, CPFIS_NONE);
    // SAFETY: valid out pointers.
    unsafe { info.GetFieldState(Field::Submit.id(), &mut state, &mut interactive) }.unwrap();
    assert_eq!(state, CPFS_HIDDEN);
    // Pressing Enter on it changes nothing and never fails.
    connect(&info, u32::MAX);
    let (response, text) = serialization(&info);
    assert_eq!((response, text.as_str()), (CPGSR_NO_CREDENTIAL_NOT_FINISHED, text_of(Text::ServiceUnavailable)));
}

#[test]
fn connect_on_a_stale_second_tile_leaves_the_running_connection_alone() {
    let h = host();
    assert_eq!(tiles(&h.provider), 3);
    // Both tiles were built while nothing ran: Mfa still says Ready once Office connects.
    let (mfa, _) = tile(&h.provider, 0);
    let (office, _) = tile(&h.provider, 1);
    set(&office, Field::User, "alice");
    set(&office, Field::Password, "pw");
    connect(&office, u32::MAX);
    assert_eq!(serialization(&office).0, CPGSR_NO_CREDENTIAL_FINISHED);
    set(&mfa, Field::User, "bob");
    set(&mfa, Field::Password, "pw");
    connect(&mfa, u32::MAX);
    let (response, text) = serialization(&mfa);
    assert_eq!(response, CPGSR_NO_CREDENTIAL_NOT_FINISHED);
    assert!(text.starts_with(text_of(Text::AlreadyRunning)), "{text}");
    // Office still runs.
    assert_eq!(WinVPNPLAP::client::status(lang()), Some(Status::Connected));
    let listing = WinVPNPLAP::client::list(lang()).unwrap();
    let office_id = &listing.configs.iter().find(|c| c.name == "Office").unwrap().file_id;
    assert_eq!(listing.active, Some((office_id.clone(), "connected".to_string())));
}

#[test]
fn a_refused_code_keeps_the_prompt_and_the_connection() {
    let h = host();
    assert_eq!(tiles(&h.provider), 3);
    let (mfa, _) = tile(&h.provider, 0);
    set(&mfa, Field::User, "alice");
    set(&mfa, Field::Password, "pw");
    connect(&mfa, u32::MAX);
    assert_eq!(serialization(&mfa).1, "Enter the code");
    // An empty code is refused on the tile; the connection still waits for the code.
    set(&mfa, Field::Code, "");
    connect(&mfa, u32::MAX);
    let (response, text) = serialization(&mfa);
    assert_eq!(
        (response, text.as_str()),
        (CPGSR_NO_CREDENTIAL_NOT_FINISHED, format!("{}. Enter the code", text_of(Text::FillInEveryField)).as_str())
    );
    assert!(matches!(WinVPNPLAP::client::status(lang()), Some(Status::NeedsResponse { .. })));
    set(&mfa, Field::Code, "123456");
    connect(&mfa, u32::MAX);
    assert_eq!(serialization(&mfa).0, CPGSR_NO_CREDENTIAL_FINISHED);
}

#[test]
fn the_list_is_asked_again_when_the_service_starts_late() {
    let _turn = turn();
    let id = uuid::Uuid::new_v4();
    assert!(WinVPNPLAP::client::use_test_pipe(&format!(r"\\.\pipe\WinVPN-test-{id}")));
    let (provider, _events, changed) = advised_provider();
    assert_eq!(changed.recv_timeout(Duration::from_secs(10)).ok(), Some(42), "the first answer never arrived");
    assert_eq!(tiles(&provider), 1);
    // The service comes up before the retries end (2 s, then 5 s more).
    let _console = Console::start_on(id);
    assert_eq!(changed.recv_timeout(Duration::from_secs(15)).ok(), Some(42), "the list was not asked again");
    assert_eq!(tiles(&provider), 3);
}

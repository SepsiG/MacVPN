//! The COM side (Windows): the class factory, `ICredentialProvider` (`CPUS_PLAP` only), and one
//! `ICredentialProviderCredential` + `IConnectableCredentialProviderCredential` per tile. Every entry point runs in
//! [`guard`]: a panic becomes `E_FAIL` and never unwinds into LogonUI. Only `Connect` waits.

use crate::client;
use crate::texts::{Lang, Text, text};
use crate::tile::{Decision, Entry, Field, POLL, Tile, TilePhase, UpProgress, decide_with_up, info_tile_needed};
use crate::wire::{Answer, FieldKind, Listing};
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::*;
use windows::Win32::Globalization::GetUserDefaultUILanguage;
use windows::Win32::Graphics::Gdi::HBITMAP;
use windows::Win32::System::Com::*;
use windows::Win32::UI::Shell::*;
use windows::core::*;
use zeroize::Zeroizing;

/// The provider's CLSID (plan R16; the MSI registers it). Never the spike's.
pub const CLSID_PROVIDER: GUID = GUID::from_u128(0x6b8e2f4a_3c1d_4e7b_9a52_0d4f8c1e7b36);

fn guard<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| Err(E_FAIL.into()))
}

/// A copy of `s` in CoTaskMem memory, as credential provider out-strings must be.
fn co_str(s: &str) -> Result<PWSTR> {
    // SAFETY: the HSTRING is NUL-terminated and lives across the call.
    unsafe { SHStrDupW(&HSTRING::from(s)) }
}

fn lang() -> Lang {
    // SAFETY: no arguments; reads the calling thread's display language.
    Lang::from_langid(unsafe { GetUserDefaultUILanguage() })
}

fn lock<T>(m: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>> {
    m.lock().map_err(|_| Error::from(E_FAIL))
}

/// The DLL's COM entry point: the class factory of [`CLSID_PROVIDER`] (any other CLSID is
/// `CLASS_E_CLASSNOTAVAILABLE`).
///
/// # Safety
/// COM contract: valid `rclsid`, `riid` and `ppv` pointers.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    let result = guard(|| {
        if rclsid.is_null() || riid.is_null() || ppv.is_null() {
            return Err(E_POINTER.into());
        }
        // SAFETY: checked non-null above; the caller passes valid pointers.
        unsafe {
            *ppv = std::ptr::null_mut();
            if *rclsid != CLSID_PROVIDER {
                return Err(CLASS_E_CLASSNOTAVAILABLE.into());
            }
            let factory: IClassFactory = Factory.into();
            factory.query(riid, ppv).ok()
        }
    });
    result.map_or_else(|e| e.code(), |()| S_OK)
}

/// Never unloads (plan R20): worker threads may still run when LogonUI asks.
#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    S_FALSE
}

#[implement(IClassFactory)]
struct Factory;

impl IClassFactory_Impl for Factory_Impl {
    fn CreateInstance(&self, outer: Ref<IUnknown>, riid: *const GUID, ppv: *mut *mut c_void) -> Result<()> {
        guard(|| {
            if riid.is_null() || ppv.is_null() {
                return Err(E_POINTER.into());
            }
            // SAFETY: checked non-null; the caller passes valid pointers.
            unsafe { *ppv = std::ptr::null_mut() };
            if !outer.is_null() {
                return Err(CLASS_E_NOAGGREGATION.into());
            }
            let provider: ICredentialProvider = Provider::default().into();
            // SAFETY: as above.
            unsafe { provider.query(riid, ppv) }.ok()
        })
    }

    fn LockServer(&self, _lock: BOOL) -> Result<()> {
        Ok(())
    }
}

/// How long the loading thread waits before it asks again when the service did not answer (it may still be
/// starting at boot; the same waits as the handover's, plan R13). The thread sleeps, then ends: no timer.
const LIST_RETRIES: [Duration; 2] = [Duration::from_secs(2), Duration::from_secs(5)];

/// What the loading thread found (`None` inside: the service could not be asked).
#[derive(Default)]
struct Loaded {
    listing: Option<Option<Listing>>,
    /// Counts the stored answers: the tiles are rebuilt when it moves on.
    generation: u64,
}

/// LogonUI's events object as `Advise` gave it, with its context.
type Advised = (Arc<AgileReference<ICredentialProviderEvents>>, usize);

/// Shared with the loading thread: plain data and the agile events reference only.
#[derive(Default)]
struct Shared {
    loaded: Mutex<Loaded>,
    events: Mutex<Option<Advised>>,
}

#[implement(ICredentialProvider)]
#[derive(Default)]
struct Provider {
    shared: Arc<Shared>,
    /// The tiles LogonUI got (rebuilt when the list arrives).
    tiles: Mutex<Vec<ICredentialProviderCredential>>,
    /// The [`Loaded::generation`] `tiles` were built from (`None`: not built yet).
    built: Mutex<Option<u64>>,
}

impl Provider_Impl {
    fn build_tiles(&self) -> Result<()> {
        let lang = lang();
        let (loaded, generation) = {
            let l = lock(&self.shared.loaded)?;
            (l.listing.clone(), l.generation)
        };
        let mut tiles = lock(&self.tiles)?;
        let mut built = lock(&self.built)?;
        if *built == Some(generation) {
            return Ok(());
        }
        *built = Some(generation);
        tiles.clear();
        match &loaded {
            None => tiles.push(Credential::info(lang, text(Text::Loading, lang)).into()),
            Some(listing) => match info_tile_needed(listing.as_ref()) {
                Some(reason) => {
                    let reason =
                        if reason.is_empty() { text(Text::ServiceUnavailable, lang).to_string() } else { reason };
                    tiles.push(Credential::info(lang, &reason).into());
                }
                None => {
                    if let Some(l) = listing {
                        for c in &l.configs {
                            tiles.push(Credential::config(lang, Tile::new(c.clone(), l.active.as_ref())).into());
                        }
                    }
                }
            },
        }
        Ok(())
    }
}

impl ICredentialProvider_Impl for Provider_Impl {
    fn SetUsageScenario(&self, cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO, _flags: u32) -> Result<()> {
        guard(|| {
            if cpus != CPUS_PLAP {
                return Err(E_NOTIMPL.into());
            }
            let shared = self.shared.clone();
            let lang = lang();
            std::thread::Builder::new()
                .name("winvpn-plap-list".into())
                .spawn(move || {
                    let _ = catch_unwind(AssertUnwindSafe(|| load(&shared, lang)));
                })
                .map_err(|_| Error::from(E_FAIL))?;
            Ok(())
        })
    }

    fn SetSerialization(&self, _pcpcs: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn Advise(&self, pcpe: Ref<ICredentialProviderEvents>, context: usize) -> Result<()> {
        guard(|| {
            let events = pcpe.ok()?;
            // Without an agile reference the loading thread cannot tell LogonUI; the tiles still come with its
            // next enumeration, so Advise itself succeeds.
            *lock(&self.shared.events)? = AgileReference::new(events).ok().map(|a| (Arc::new(a), context));
            Ok(())
        })
    }

    fn UnAdvise(&self) -> Result<()> {
        guard(|| {
            *lock(&self.shared.events)? = None;
            Ok(())
        })
    }

    fn GetFieldDescriptorCount(&self) -> Result<u32> {
        guard(|| Ok(Field::ALL.len() as u32))
    }

    fn GetFieldDescriptorAt(&self, index: u32) -> Result<*mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR> {
        guard(|| {
            let field = Field::from_id(index).ok_or_else(|| Error::from(E_INVALIDARG))?;
            let lang = lang();
            let cpft = match field {
                Field::Title => CPFT_LARGE_TEXT,
                Field::Status => CPFT_SMALL_TEXT,
                Field::User | Field::Code => CPFT_EDIT_TEXT,
                Field::Password | Field::KeyPass => CPFT_PASSWORD_TEXT,
                Field::Submit => CPFT_SUBMIT_BUTTON,
            };
            let label = field.label().map_or(text(Text::Title, lang), |t| text(t, lang));
            let label = co_str(label)?;
            // SAFETY: a CoTaskMem allocation of the descriptor's size, written whole; LogonUI frees both.
            unsafe {
                let p = CoTaskMemAlloc(size_of::<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR>())
                    .cast::<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR>();
                if p.is_null() {
                    CoTaskMemFree(Some(label.0.cast()));
                    return Err(E_OUTOFMEMORY.into());
                }
                p.write(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR {
                    dwFieldID: field.id(),
                    cpft,
                    pszLabel: label,
                    guidFieldType: GUID::zeroed(),
                });
                Ok(p)
            }
        })
    }

    fn GetCredentialCount(&self, count: *mut u32, default: *mut u32, auto_logon: *mut BOOL) -> Result<()> {
        guard(|| {
            if count.is_null() || default.is_null() || auto_logon.is_null() {
                return Err(E_POINTER.into());
            }
            self.build_tiles()?;
            let n = lock(&self.tiles)?.len() as u32;
            // SAFETY: checked non-null.
            unsafe {
                *count = n;
                *default = CREDENTIAL_PROVIDER_NO_DEFAULT;
                *auto_logon = FALSE;
            }
            Ok(())
        })
    }

    fn GetCredentialAt(&self, index: u32) -> Result<ICredentialProviderCredential> {
        guard(|| {
            let tiles = lock(&self.tiles)?;
            tiles.get(index as usize).cloned().ok_or_else(|| Error::from(E_INVALIDARG))
        })
    }
}

/// The loading thread: asks for the list, stores it, then tells LogonUI the tiles changed. When the service did
/// not answer it asks again after each of [`LIST_RETRIES`], and tells LogonUI again once a list arrives.
fn load(shared: &Shared, lang: Lang) {
    let listing = client::list(lang);
    let found = listing.is_some();
    store(shared, listing);
    notify(shared);
    if found {
        return;
    }
    for wait in LIST_RETRIES {
        std::thread::sleep(wait);
        if let Some(listing) = client::list(lang) {
            store(shared, Some(listing));
            notify(shared);
            return;
        }
    }
}

fn store(shared: &Shared, listing: Option<Listing>) {
    if let Ok(mut l) = shared.loaded.lock() {
        l.listing = Some(listing);
        l.generation += 1;
    }
}

/// The current advise (`None` after `UnAdvise`).
fn advised(shared: &Shared) -> Option<Advised> {
    shared.events.lock().ok().and_then(|e| e.as_ref().map(|(r, c)| (r.clone(), *c)))
}

/// `CredentialsChanged` to LogonUI, when it still listens.
fn notify(shared: &Shared) {
    // Not under the lock: LogonUI calls back into the provider (Advise, GetCredentialCount) from here.
    let Some((agile, context)) = advised(shared) else { return };
    // This thread joins the multi-threaded apartment for the call: the agile reference resolves to a proxy that
    // marshals it to LogonUI's UI thread (or to the object itself when it is agile).
    // SAFETY: no reserved argument; balanced by CoUninitialize below when it succeeded.
    let joined = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.is_ok();
    if let Ok(events) = agile.resolve() {
        // `UnAdvise` may have come while resolving: call only while this advise is still the current one (the
        // window left is the call itself, which cannot run under the lock).
        if advised(shared).is_some_and(|(current, _)| Arc::ptr_eq(&current, &agile)) {
            // SAFETY: a resolved interface of LogonUI's events object; the context it gave in Advise.
            let _ = unsafe { events.CredentialsChanged(context) };
        }
    }
    drop(agile);
    if joined {
        // SAFETY: balances the successful CoInitializeEx of this thread; every COM reference is released above.
        unsafe { CoUninitialize() };
    }
}

/// A tile: a config, or an info tile (loading, unavailable, unsafe folder).
enum Kind {
    Config(Tile),
    Info(String),
}

/// What the user typed (zeroed on drop and after every `Connect`).
#[derive(Default)]
struct Values {
    user: Zeroizing<String>,
    password: Zeroizing<String>,
    keypass: Zeroizing<String>,
    code: Zeroizing<String>,
}

#[implement(ICredentialProviderCredential, IConnectableCredentialProviderCredential)]
struct Credential {
    lang: Lang,
    kind: Mutex<Kind>,
    values: Mutex<Values>,
    events: Mutex<Option<ICredentialProviderCredentialEvents>>,
}

impl Credential {
    fn info(lang: Lang, message: &str) -> Credential {
        Credential {
            lang,
            kind: Mutex::new(Kind::Info(message.to_string())),
            values: Mutex::default(),
            events: Mutex::default(),
        }
    }

    fn config(lang: Lang, tile: Tile) -> Credential {
        Credential { lang, kind: Mutex::new(Kind::Config(tile)), values: Mutex::default(), events: Mutex::default() }
    }
}

impl Credential_Impl {
    fn tile(&self) -> Result<Option<Tile>> {
        Ok(match &*lock(&self.kind)? {
            Kind::Config(t) => Some(t.clone()),
            Kind::Info(_) => None,
        })
    }

    fn shown(&self, field: Field) -> Result<bool> {
        Ok(match &*lock(&self.kind)? {
            Kind::Config(t) => t.shown(field),
            Kind::Info(_) => matches!(field, Field::Title | Field::Status),
        })
    }

    /// The field the submit arrow sits next to: the tile's choice, the status line on the info tile.
    fn submit_adjacent(&self) -> Result<Field> {
        Ok(match &*lock(&self.kind)? {
            Kind::Config(t) => t.submit_adjacent(),
            Kind::Info(_) => Field::Status,
        })
    }

    fn focused(&self) -> Result<Option<Field>> {
        Ok(match &*lock(&self.kind)? {
            Kind::Config(t) => t.focused(),
            Kind::Info(_) => None,
        })
    }

    fn status_text(&self) -> Result<String> {
        Ok(match &*lock(&self.kind)? {
            Kind::Config(t) => t.status_text(self.lang),
            Kind::Info(m) => m.clone(),
        })
    }

    /// Pushes the status line, the field visibility, the arrow's place and the cleared secret fields to LogonUI.
    /// LogonUI reads `GetSubmitButtonValue` only when it lays out the tile, so a phase that shows other fields
    /// (the server's code, connected) moves the arrow with `SetFieldSubmitButton`, after the fields are shown.
    fn push(&self) -> Result<()> {
        let Some(events) = lock(&self.events)?.clone() else { return Ok(()) };
        let me: ICredentialProviderCredential = self.to_interface();
        let status = HSTRING::from(self.status_text()?);
        let empty = HSTRING::new();
        // SAFETY: our own interface and NUL-terminated strings that outlive the calls.
        unsafe {
            events.SetFieldString(&me, Field::Status.id(), &status)?;
            for field in [Field::Password, Field::KeyPass, Field::Code] {
                events.SetFieldString(&me, field.id(), &empty)?;
            }
            for field in Field::ALL {
                let state = if self.shown(field)? { field_state(field) } else { CPFS_HIDDEN };
                events.SetFieldState(&me, field.id(), state)?;
            }
            events.SetFieldSubmitButton(&me, Field::Submit.id(), self.submit_adjacent()?.id())?;
            if let Some(field) = self.focused()? {
                events.SetFieldInteractiveState(&me, field.id(), CPFIS_FOCUSED)?;
            }
        }
        Ok(())
    }

    fn up_body(&self, tile: &Tile) -> Result<Zeroizing<Vec<u8>>> {
        let v = lock(&self.values)?;
        let values: Vec<(FieldKind, &str)> = tile
            .config
            .fields
            .iter()
            .map(|f| {
                let value: &str = match f {
                    FieldKind::User => &v.user,
                    FieldKind::Password => &v.password,
                    FieldKind::KeyPass => &v.keypass,
                    FieldKind::Code => &v.code,
                };
                (*f, value)
            })
            .collect();
        Ok(crate::wire::up_body(&values))
    }

    /// `Connect`: what the tile's phase says, rechecked against a fresh list, then the status loop (plan R8, R11,
    /// R12, R18).
    fn connect(&self, q: Option<&IQueryContinueWithStatus>) -> Result<()> {
        let Some(mut tile) = self.tile()? else { return Ok(()) };
        let lang = self.lang;
        let say = |t: Text| {
            if let Some(q) = q {
                // SAFETY: a NUL-terminated string alive across the call.
                let _ = unsafe { q.SetStatusMessage(&HSTRING::from(text(t, lang))) };
            }
        };
        say(Text::Connecting);
        let unavailable = || text(Text::ServiceUnavailable, lang).to_string();
        // The phase was the list's when the tiles were built: another tile may have connected since.
        match tile.recheck(client::list(lang).as_ref(), lang) {
            Err(phase) => tile.phase = phase,
            Ok(Entry::Down) => {
                say(Text::Disconnecting);
                tile.phase =
                    if client::down(lang) { TilePhase::Disconnected } else { TilePhase::Failed(unavailable()) };
            }
            Ok(Entry::Respond) => {
                let code = Zeroizing::new(lock(&self.values)?.code.to_string());
                // A refused code keeps the prompt: the connection still waits for one.
                if code.trim().is_empty() {
                    tile.code_refused(text(Text::FillInEveryField, lang).to_string());
                } else {
                    match client::respond(&code, lang) {
                        Ok(()) => run(&mut tile, None, q, lang),
                        Err(message) => {
                            tile.code_refused(message.filter(|m| !m.is_empty()).unwrap_or_else(unavailable))
                        }
                    }
                }
            }
            Ok(Entry::Up) => {
                tile.spent = Duration::ZERO;
                let up = client::start_up(&tile.config.file_id, self.up_body(&tile)?, lang);
                run(&mut tile, Some(up), q, lang);
            }
        }
        let user = lock(&self.values)?.user.clone();
        *lock(&self.values)? = Values { user, ..Values::default() };
        *lock(&self.kind)? = Kind::Config(tile);
        self.push()
    }
}

/// Whether LogonUI says go on (the raw call: the wrapper maps `S_FALSE`, "stop", to `Ok`).
fn query_continue(q: &IQueryContinueWithStatus) -> bool {
    // SAFETY: a live interface; QueryContinue takes no arguments.
    unsafe { (Interface::vtable(q).base__.QueryContinue)(Interface::as_raw(q)) == S_OK }
}

/// The up worker's answer once it came (`Pending` before).
fn up_progress(up: &Receiver<std::result::Result<Answer, ()>>, lang: Lang) -> UpProgress {
    let failed = |reason: &str| {
        let reason = reason.trim();
        UpProgress::Refused(if reason.is_empty() { text(Text::ServiceUnavailable, lang) } else { reason }.to_string())
    };
    match up.try_recv() {
        Err(TryRecvError::Empty) => UpProgress::Pending,
        Ok(Ok(a)) if a.code == 0 => UpProgress::Settled,
        Ok(Ok(a)) => failed(&a.stderr),
        Ok(Err(())) | Err(TryRecvError::Disconnected) => failed(""),
    }
}

/// The status loop: every [`POLL`] the up worker's answer, the status and `QueryContinue`, until
/// [`decide_with_up`] ends it. `up`: this `Connect`'s own `prelogon-up` (`None`: it sent a code). Only this
/// attempt is ever taken down: a refused up finishes without `prelogon-down`.
fn run(
    tile: &mut Tile,
    up: Option<Receiver<std::result::Result<Answer, ()>>>,
    q: Option<&IQueryContinueWithStatus>,
    lang: Lang,
) {
    let mut progress = if up.is_some() { UpProgress::Pending } else { UpProgress::Settled };
    let mut last = Instant::now();
    loop {
        std::thread::sleep(POLL);
        tile.spent += last.elapsed();
        last = Instant::now();
        let cancelled = q.is_some_and(|q| !query_continue(q));
        if let (UpProgress::Pending, Some(rx)) = (&progress, &up) {
            progress = up_progress(rx, lang);
        }
        let decision = match &progress {
            UpProgress::Refused(reason) => Decision::Finish(TilePhase::Failed(reason.clone())),
            _ => match client::status(lang) {
                Some(status) => decide_with_up(&progress, &status, tile.spent, cancelled),
                // No status while the up runs: its own answer comes when the service is gone.
                None if progress == UpProgress::Pending => {
                    decide_with_up(&progress, &crate::wire::Status::Connecting, tile.spent, cancelled)
                }
                None => Decision::TakeDown(TilePhase::Failed(text(Text::ServiceUnavailable, lang).to_string())),
            },
        };
        match decision {
            Decision::Wait => {}
            Decision::Finish(phase) => {
                tile.phase = phase;
                return;
            }
            Decision::TakeDown(phase) => {
                if let Some(q) = q {
                    // SAFETY: a NUL-terminated string alive across the call.
                    let _ = unsafe { q.SetStatusMessage(&HSTRING::from(text(Text::Disconnecting, lang))) };
                }
                let _ = client::down(lang);
                tile.phase = phase;
                return;
            }
        }
    }
}

fn field_state(field: Field) -> CREDENTIAL_PROVIDER_FIELD_STATE {
    if field == Field::Title { CPFS_DISPLAY_IN_BOTH } else { CPFS_DISPLAY_IN_SELECTED_TILE }
}

impl ICredentialProviderCredential_Impl for Credential_Impl {
    fn Advise(&self, pcpce: Ref<ICredentialProviderCredentialEvents>) -> Result<()> {
        guard(|| {
            *lock(&self.events)? = pcpce.cloned();
            Ok(())
        })
    }

    fn UnAdvise(&self) -> Result<()> {
        guard(|| {
            *lock(&self.events)? = None;
            Ok(())
        })
    }

    fn SetSelected(&self) -> Result<BOOL> {
        guard(|| Ok(FALSE))
    }

    fn SetDeselected(&self) -> Result<()> {
        guard(|| {
            let user = lock(&self.values)?.user.clone();
            *lock(&self.values)? = Values { user, ..Values::default() };
            Ok(())
        })
    }

    fn GetFieldState(
        &self,
        id: u32,
        state: *mut CREDENTIAL_PROVIDER_FIELD_STATE,
        interactive: *mut CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    ) -> Result<()> {
        guard(|| {
            let field = Field::from_id(id).ok_or_else(|| Error::from(E_INVALIDARG))?;
            if state.is_null() || interactive.is_null() {
                return Err(E_POINTER.into());
            }
            let shown = self.shown(field)?;
            let focused = self.focused()? == Some(field);
            // SAFETY: checked non-null.
            unsafe {
                *state = if shown { field_state(field) } else { CPFS_HIDDEN };
                *interactive = if focused { CPFIS_FOCUSED } else { CPFIS_NONE };
            }
            Ok(())
        })
    }

    fn GetStringValue(&self, id: u32) -> Result<PWSTR> {
        guard(|| match Field::from_id(id) {
            Some(Field::Title) => match &*lock(&self.kind)? {
                Kind::Config(t) => co_str(&t.config.name),
                Kind::Info(_) => co_str(text(Text::Title, self.lang)),
            },
            Some(Field::Status) => co_str(&self.status_text()?),
            Some(Field::User) => co_str(&lock(&self.values)?.user),
            Some(Field::Password | Field::KeyPass | Field::Code) => co_str(""),
            _ => Err(E_INVALIDARG.into()),
        })
    }

    fn GetBitmapValue(&self, _id: u32) -> Result<HBITMAP> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn GetCheckboxValue(&self, _id: u32, _checked: *mut BOOL, _label: *mut PWSTR) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn GetSubmitButtonValue(&self, id: u32) -> Result<u32> {
        guard(|| if id == Field::Submit.id() { Ok(self.submit_adjacent()?.id()) } else { Err(E_INVALIDARG.into()) })
    }

    fn GetComboBoxValueCount(&self, _id: u32, _items: *mut u32, _selected: *mut u32) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn GetComboBoxValueAt(&self, _id: u32, _item: u32) -> Result<PWSTR> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn SetStringValue(&self, id: u32, psz: &PCWSTR) -> Result<()> {
        guard(|| {
            // `to_string` decodes UTF-16 into a String that grows while it decodes: non-ASCII text (2-3 bytes per
            // character) can reallocate it, freeing an unwiped partial copy of the secret. windows-rs offers no
            // pre-sized decode into a caller's buffer; the copies stay in LogonUI's own heap.
            // SAFETY: LogonUI passes a NUL-terminated string alive across the call.
            let value = Zeroizing::new(unsafe { psz.to_string() }.map_err(|_| Error::from(E_INVALIDARG))?);
            let mut v = lock(&self.values)?;
            match Field::from_id(id) {
                Some(Field::User) => v.user = value,
                Some(Field::Password) => v.password = value,
                Some(Field::KeyPass) => v.keypass = value,
                Some(Field::Code) => v.code = value,
                _ => return Err(E_INVALIDARG.into()),
            }
            Ok(())
        })
    }

    fn SetCheckboxValue(&self, _id: u32, _checked: BOOL) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn SetComboBoxSelectedValue(&self, _id: u32, _item: u32) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    fn CommandLinkClicked(&self, _id: u32) -> Result<()> {
        guard(|| Err(E_NOTIMPL.into()))
    }

    /// No Windows credential, ever: "finished" once connected (LogonUI goes back to the sign-in tiles), otherwise
    /// the status text stays on this tile.
    fn GetSerialization(
        &self,
        response: *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
        _cs: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        text_out: *mut PWSTR,
        icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        guard(|| {
            if response.is_null() {
                return Err(E_POINTER.into());
            }
            let tile = self.tile()?;
            let finished = tile.as_ref().is_some_and(Tile::finished);
            let status = self.status_text()?;
            let status_icon = match tile.map(|t| t.phase) {
                Some(TilePhase::Failed(_) | TilePhase::TimedOut) => CPSI_ERROR,
                Some(
                    TilePhase::Cancelled | TilePhase::OtherRunning | TilePhase::NeedsCode { refused: Some(_), .. },
                ) => CPSI_WARNING,
                _ => CPSI_NONE,
            };
            // SAFETY: checked non-null; the optional out-parameters are checked one by one.
            unsafe {
                *response = if finished { CPGSR_NO_CREDENTIAL_FINISHED } else { CPGSR_NO_CREDENTIAL_NOT_FINISHED };
                if !text_out.is_null() {
                    *text_out = if finished { PWSTR::null() } else { co_str(&status)? };
                }
                if !icon.is_null() {
                    *icon = if finished { CPSI_NONE } else { status_icon };
                }
            }
            Ok(())
        })
    }

    fn ReportResult(
        &self,
        _status: NTSTATUS,
        _substatus: NTSTATUS,
        _text: *mut PWSTR,
        _icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        guard(|| Ok(()))
    }
}

impl IConnectableCredentialProviderCredential_Impl for Credential_Impl {
    fn Connect(&self, pqcws: Ref<IQueryContinueWithStatus>) -> Result<()> {
        // A failure shows on the tile; Connect itself always succeeds (plan R12).
        guard(|| {
            let _ = self.connect(pqcws.as_ref());
            Ok(())
        })
    }

    fn Disconnect(&self) -> Result<()> {
        guard(|| Ok(()))
    }
}

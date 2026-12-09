//! The installed pre-logon provider (CI `windows-admin`: the MSI installed with `PRELOGON=1`, run as an
//! administrator). The COM class and the PLAP key point at the installed DLL, the provider loads from there, and the
//! real WinVPN Service refuses a caller that is not SYSTEM.
#![cfg(windows)]
#![allow(non_snake_case)]
// COM calls into the installed provider, as LogonUI makes them.
#![allow(unsafe_code)]

use std::io::{Read, Write};
use std::process::Command;
use std::time::Duration;

const CLSID: &str = "{6B8E2F4A-3C1D-4E7B-9A52-0D4F8C1E7B36}";

/// `reg.exe query KEY /ve` (the default value) or `/v VALUE`; the key must exist.
fn reg_query(key: &str, value: Option<&str>) -> String {
    let mut c = Command::new(r"C:\Windows\System32\reg.exe");
    c.args(["query", key]);
    match value {
        Some(v) => c.args(["/v", v]),
        None => c.arg("/ve"),
    };
    let out = c.output().unwrap();
    assert!(out.status.success(), "{key} is not registered");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
#[ignore = "admin: needs the MSI installed with PRELOGON=1 (CI windows-admin)"]
fn admin_the_installed_provider_is_registered() {
    let server_key = format!(r"HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32");
    let server = reg_query(&server_key, None);
    assert!(server.contains(r"\WinVPN\WinVPNPLAP.dll"), "{server}");
    assert!(reg_query(&server_key, Some("ThreadingModel")).contains("Apartment"));
    let plap = reg_query(
        &format!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\PLAP Providers\{CLSID}"),
        None,
    );
    assert!(plap.contains("WinVPN"), "{plap}");
}

#[test]
#[ignore = "admin: needs the MSI installed with PRELOGON=1 (CI windows-admin)"]
fn admin_the_installed_provider_creates_an_instance() {
    use WinVPNPLAP::com::CLSID_PROVIDER;
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    };
    use windows::Win32::UI::Shell::{CPUS_LOGON, ICredentialProvider};
    // SAFETY: COM is initialized once on this test's thread; the class is the installed in-process server.
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok().unwrap();
        let provider: ICredentialProvider = CoCreateInstance(&CLSID_PROVIDER, None, CLSCTX_INPROC_SERVER).unwrap();
        // Not the network sign-in: every other scenario is refused and the DLL stays quiet.
        assert!(provider.SetUsageScenario(CPUS_LOGON, 0).is_err());
    }
}

#[test]
#[ignore = "admin: needs the installed WinVPN Service (CI windows-admin)"]
fn admin_a_non_system_caller_gets_the_usage_error_from_the_real_service() {
    use macvpn_winsys::pipe::{self, ServerTrust};
    let mut s =
        pipe::connect_with(WinVPNPLAP::wire::PIPE_NAME, Duration::from_secs(5), ServerTrust::LocalSystem).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(&WinVPNPLAP::wire::encode_request(&["prelogon-list"], b"")).unwrap();
    let mut out = Vec::new();
    // The service closes the pipe after its answer (a broken pipe at the end is fine).
    let _ = s.read_to_end(&mut out);
    let answer = WinVPNPLAP::wire::parse_response(&out).unwrap();
    assert_eq!(answer.code, 2, "{}", answer.stderr);
}

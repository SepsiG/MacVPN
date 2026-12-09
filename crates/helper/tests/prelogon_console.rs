//! The pre-logon requests end to end as a standard user: the debug console with `--fake-openvpn` and
//! `--prelogon-dir` (the console's own user is the pre-logon caller) runs the real OpenVPN engine over a folder
//! the test fills (plan Task 9; spec section 6).
#![cfg(all(windows, debug_assertions))]

use macvpn_core::service_proto::{self as proto, Response};
use macvpn_helper::windows::prelogon::file_id;
use macvpn_winsys::file::{self, Protection};
use macvpn_winsys::pipe::{self, ServerTrust};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BASE: &str = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\nnobind\nauth-user-pass\n";

struct Console {
    child: Child,
    pipe: String,
    data: PathBuf,
    base: PathBuf,
}

impl Console {
    fn start() -> Console {
        let id = uuid::Uuid::new_v4();
        // In ProgramData, as the real folder: the temp folder's profile folders may grant another account full
        // control (a test machine's maintainer), which the folder's ancestor rule rightly refuses.
        let base = macvpn_winsys::known::program_data().unwrap().join(format!("winvpn-prelogon-e2e-{id}"));
        let dir = base.join("WinVPN-Managed").join("prelogon");
        for d in [&base, &base.join("WinVPN-Managed"), &dir] {
            file::create_dir(d, Some(Protection::Private)).unwrap();
        }
        std::fs::write(dir.join("Office.ovpn"), format!("# winvpn-fake: userpass\n{BASE}")).unwrap();
        std::fs::write(dir.join("Mfa.ovpn"), format!("# winvpn-fake: crv1\n{BASE}")).unwrap();
        std::fs::write(dir.join("Denied.ovpn"), format!("# winvpn-fake: authfail\n{BASE}")).unwrap();
        let pipe = format!(r"\\.\pipe\WinVPN-test-{id}");
        let data = std::env::temp_dir().join(format!("winvpn-prelogon-data-{id}"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_mvpn"))
            .args(["console", "--pipe", &pipe, "--data", data.to_str().unwrap(), "--fake-openvpn"])
            .args(["--prelogon-dir", dir.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut first = String::new();
        BufReader::new(child.stdout.as_mut().unwrap()).read_line(&mut first).unwrap();
        assert_eq!(first.trim(), "ready");
        Console { child, pipe, data, base }
    }

    fn call(&self, args: &[&str], body: &[u8]) -> Response {
        let mut s = pipe::connect_with(&self.pipe, Duration::from_secs(5), ServerTrust::SameUser).unwrap();
        proto::write_request(&mut s, args, body).unwrap();
        proto::read_response(&mut s).unwrap()
    }

    fn status(&self) -> String {
        String::from_utf8(self.call(&["prelogon-status"], b"").stdout).unwrap()
    }

    fn wait_for(&self, want: &str) {
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            let s = self.status();
            if s.starts_with(want) {
                return;
            }
            assert!(Instant::now() < until, "waiting for {want}, last {s}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.data);
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn err(r: &Response) -> String {
    String::from_utf8_lossy(&r.stderr).trim().to_string()
}

#[test]
fn the_list_shows_the_folders_configs() {
    let c = Console::start();
    let r = c.call(&["prelogon-list"], b"");
    assert_eq!(r.code, 0, "{}", err(&r));
    let out = String::from_utf8(r.stdout).unwrap();
    for name in ["Denied", "Mfa", "Office"] {
        let id = file_id(&format!("{name}.ovpn"));
        assert!(out.contains(&format!("config {id} user,password {name}\n")), "{out}");
    }
}

#[test]
fn user_name_and_password_connect_and_down_disconnects() {
    let c = Console::start();
    let r = c.call(&["prelogon-up", &file_id("Office.ovpn")], b"username=alice\npassword=pw\n");
    assert_eq!(r.code, 0, "{}", err(&r));
    assert_eq!(c.status(), "connected\n");
    // The console user's own status does not show the sign-in screen's connection before a handover.
    assert_eq!(String::from_utf8(c.call(&["status"], b"").stdout).unwrap(), "[]\n");
    assert_eq!(c.call(&["prelogon-down"], b"").code, 0);
    assert_eq!(c.status(), "idle\n");
}

#[test]
fn a_server_challenge_is_answered_with_respond() {
    let c = Console::start();
    let (pipe, mfa) = (c.pipe.clone(), file_id("Mfa.ovpn"));
    let up = std::thread::spawn(move || {
        let mut s = pipe::connect_with(&pipe, Duration::from_secs(5), ServerTrust::SameUser).unwrap();
        proto::write_request(&mut s, &["prelogon-up", &mfa], b"username=alice\npassword=pw\n").unwrap();
        proto::read_response(&mut s).unwrap()
    });
    c.wait_for("needs-response 1 Enter the code");
    assert_eq!(c.call(&["prelogon-respond"], b"response=123456\n").code, 0);
    let r = up.join().unwrap();
    assert_eq!(r.code, 0, "{}", err(&r));
    assert_eq!(c.status(), "connected\n");
}

#[test]
fn an_authentication_failure_is_reported() {
    let c = Console::start();
    let r = c.call(&["prelogon-up", &file_id("Denied.ovpn")], b"username=alice\npassword=wrong\n");
    assert_eq!(r.code, 1);
    assert!(c.status().starts_with("failed "));
    assert_eq!(c.call(&["prelogon-down"], b"").code, 0);
    assert_eq!(c.status(), "idle\n");
}

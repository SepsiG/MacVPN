//! OpenVPN up/down, and the `mvpn` side of the MFA management bridge (spec 10f).
//!
//! OpenVPN always starts with a management interface (a unix socket in the root 0700 run directory) whose only client
//! is the root-side bridge (`mvpn-mgmt`, see [`crate::macos::mgmt_bridge`]). The user name and password go through the
//! bridge (`$RUN/mgmt-creds`, root 0600, read once and deleted). Whether the connection is up is decided only from the
//! root-only `$RUN/openvpn.log`.

use crate::macos::ctx::{Ctx, Exit, R, tr};
use crate::macos::exec::Cmd;
use crate::macos::fsx;
use crate::macos::log::{self, flush_root_log};
use crate::macos::paths::{is_dir, is_file, is_symlink};
use crate::macos::procs;
use crate::shared::bridge::valid_status;
use std::path::{Path, PathBuf};

/// Is the recorded openvpn still running under that name (pid reuse)?
pub fn ovpn_alive(pid: &str) -> bool {
    procs::alive_as(pid, "openvpn")
}

/// The bridge's process name (its `argv[0]`): `ps` shows it, so a recycled pid is not mistaken for the bridge.
pub const BRIDGE_NAME: &str = "mvpn-mgmt";

/// Is the bridge alive (a running, non-zombie process named `mvpn-mgmt`)?
pub fn mgmt_alive(pid: &str) -> bool {
    procs::alive_as(pid, BRIDGE_NAME)
}

/// `mgmt_status`: the bridge's root-only state for `mvpn` (strict format).
pub fn mgmt_status(run: &Path) -> Option<String> {
    let f = run.join("mgmt-status");
    if !is_file(&f) || is_symlink(&f) {
        return None;
    }
    let data = log::read_range(&f, 0, 64)?;
    let first = data.split(|&b| b == b'\n').next().unwrap_or_default();
    let s = std::str::from_utf8(first).ok()?;
    valid_status(s).then(|| s.to_string())
}

/// OpenVPN completed a connect in run directory `run`: its root-only `openvpn.log` says "Initialization Sequence
/// Completed", or the bridge saw a CONNECTED state (its run file `tunnel`, written then). OpenVPN 2.7's `--mute`
/// can swallow the log line (it shares mute category 0 with the route lines before it); the management interface
/// never mutes. Symlinks never count.
pub fn ovpn_completed(run: &Path) -> bool {
    let (olog, tunnel) = (run.join("openvpn.log"), run.join("tunnel"));
    (is_file(&olog) && !is_symlink(&olog) && log::ovpn_done_file(&olog)) || (is_file(&tunnel) && !is_symlink(&tunnel))
}

/// `fail_openvpn`: stop the process, restore DNS, remove the run directory, exit.
fn fail(ctx: &Ctx, msg: String) -> Exit {
    let _ = cleanup(ctx);
    if !ctx.dry() {
        fsx::remove_rf(ctx.run());
    }
    ctx.die(msg)
}

/// `mgmt_fail`: a final bridge state → a failed up with its message.
fn mgmt_fail(ctx: &Ctx, st: Option<&str>) -> R {
    let key = match st {
        Some("failed") => "Authentication failed",
        Some("cancelled") => "Authentication cancelled",
        Some("timeout") => "Timed out waiting for authentication",
        _ => return Ok(()),
    };
    Err(fail(ctx, tr(key, &[])))
}

/// `prepare_ui`: the state directory (`/var/run/macvpn-ui`, root 755): the user can read their own 0600
/// `<id>.json` there but cannot place a symlink or another file. A symlink or non-directory is replaced.
fn prepare_ui(ctx: &Ctx) -> R {
    if ctx.dry() {
        return Ok(());
    }
    let ui = &ctx.s.ui_base;
    if is_symlink(ui) || (crate::macos::paths::exists(ui) && !is_dir(ui)) {
        fsx::remove_file(ui);
    }
    let made = std::fs::create_dir_all(ui).is_ok() && !is_symlink(ui) && fsx::chmod(ui, 0o755).is_ok();
    if !made {
        return Err(fail(ctx, tr("Cannot create: %@", &[&ui.display().to_string()])));
    }
    if !ctx.s.test_mode {
        let _ = std::os::unix::fs::lchown(ui, Some(0), Some(0));
    }
    fsx::remove_file(&ui.join(format!("{}.json", ctx.id)));
    Ok(())
}

/// `start_mgmt`: the bridge in the background (stdin `/dev/null`, output – event lines without secrets – into the
/// log). Its argv holds no secret.
fn start_mgmt(ctx: &Ctx) -> R {
    let Some(user) = ctx.user() else {
        return Err(fail(ctx, tr("Unknown user", &[])));
    };
    let mut cmd = Cmd::new(&ctx.s.mgmt).args([
        "--id".to_string(),
        ctx.id.clone(),
        "--run".into(),
        ctx.run().display().to_string(),
        "--ui".into(),
        ctx.s.ui_base.display().to_string(),
        "--uid".into(),
        user.uid.to_string(),
        "--gid".into(),
        user.gid.to_string(),
        "--max-wait".into(),
        ctx.s.mfa_max.to_string(),
    ]);
    cmd.arg0 = Some(BRIDGE_NAME.into());
    cmd.shown = BRIDGE_NAME.into();
    if let Some(pid) = ctx.run_bg(&cmd)? {
        let _ = fsx::write_line(&ctx.run().join("mgmt.pid"), &pid.to_string());
    }
    Ok(())
}

/// `stop_mgmt`
fn stop_mgmt(ctx: &Ctx) {
    let pid = fsx::cat(&ctx.run().join("mgmt.pid"));
    if !mgmt_alive(&pid) {
        return;
    }
    ctx.log.cmd(&format!("kill {pid}"));
    procs::signal(&pid, crate::macos::sys::SIGTERM);
    for _ in 0..10 {
        if !mgmt_alive(&pid) {
            break;
        }
        crate::macos::exec::sleep_ms(200, false);
    }
    if mgmt_alive(&pid) {
        procs::signal(&pid, crate::macos::sys::SIGKILL);
    }
}

/// `up_openvpn`
pub fn up(ctx: &mut Ctx) -> R {
    let Some(ovpn) = ctx.find_tool("openvpn") else {
        return Err(ctx.die(tr("openvpn not found (brew install openvpn)", &[])));
    };
    let verb = if ctx.a.debug { "5" } else { "3" };
    if !ctx.dry() && !crate::macos::exec::is_executable(&ctx.s.mgmt) {
        return Err(ctx.die(tr(
            "mvpn-mgmt not found: %@ (reinstall the root layer in System Status)",
            &[&ctx.s.mgmt.display().to_string()],
        )));
    }
    let run = ctx.run().to_path_buf();
    let olog = run.join("openvpn.log");
    let log_path = ctx.log.path().map(|p| p.display().to_string()).unwrap_or_default();
    let hook = format!("{} hook ovpn-dns {} {}", ctx.s.hook_program().display(), run.display(), log_path);
    // The management options come after the config, so they override the same directives of the config (which
    // the validator forbids anyway).
    let mut args: Vec<String> = vec![
        "--config".into(),
        run.join("config").display().to_string(),
        "--script-security".into(),
        "2".into(),
        "--up".into(),
        hook.clone(),
        "--down".into(),
        hook.clone(),
        "--writepid".into(),
        run.join("pid").display().to_string(),
        "--log-append".into(),
        olog.display().to_string(),
        "--daemon".into(),
        format!("mvpn-{}", ctx.id),
        // At most 20 consecutive messages of one kind (e.g. "write UDPv4: Network is unreachable" while offline).
        "--mute".into(),
        "20".into(),
        "--verb".into(),
        verb.into(),
        "--management".into(),
        run.join("mgmt.sock").display().to_string(),
        "unix".into(),
        "--management-client-user".into(),
        "root".into(),
        "--management-hold".into(),
        "--management-query-passwords".into(),
        "--auth-retry".into(),
        "interact".into(),
        "--setenv".into(),
        "IV_SSO".into(),
        "openurl,webauth,crtext".into(),
    ];
    // OpenVPN 2.7: the same hook as `--dns-updown` too, so it gets `--dns … resolve-domains` (the Targeted mode
    // and the fallback need them). 2.6 does not know the option (and would refuse to start), so it is passed only
    // from 2.7 on. OpenVPN runs `--dns-updown` as ONE program path (`argv_printf("%s")`, no argument splitting,
    // unlike `--up`), so it gets a root-only wrapper in the run directory that calls the hook with its arguments.
    if !ctx.dry() && dns_updown_supported(openvpn_version(ctx, &ovpn)) {
        let wrapper = run.join(DNS_UPDOWN_WRAPPER);
        let script =
            dns_updown_script(&ctx.s.hook_program().display().to_string(), &run.display().to_string(), &log_path);
        match script {
            Some(text)
                if fsx::write_file(&wrapper, text.as_bytes(), 0o700).is_ok() && fsx::chmod(&wrapper, 0o700).is_ok() =>
            {
                args.push("--dns-updown".into());
                args.push(wrapper.display().to_string());
            }
            _ => {
                // Without `--dns-updown` (but with `--up`) OpenVPN runs no DNS script of its own, and the `--up`
                // hook gets the pushed DNS as foreign options, as on 2.6.
                ctx.log.step(&tr("the DNS step of OpenVPN cannot be prepared; the pushed DNS options are used", &[]));
            }
        }
    }
    // User name and password go through the bridge (root 0600 file, deleted by the bridge right after reading).
    if !ctx.secrets.user.is_empty() || !ctx.secrets.pass.is_empty() {
        let mut creds = zeroize::Zeroizing::new(Vec::new());
        creds.extend_from_slice(b"username=");
        creds.extend_from_slice(&ctx.secrets.user);
        creds.extend_from_slice(b"\npassword=");
        creds.extend_from_slice(&ctx.secrets.pass);
        creds.extend_from_slice(if ctx.secrets.packed { b"\npacked=1\n" } else { b"\npacked=0\n" });
        let _ = fsx::write_file(&run.join("mgmt-creds"), &creds, 0o600);
        let _ = fsx::chmod(&run.join("mgmt-creds"), 0o600);
        args.push("--auth-user-pass".into());
    }
    // The private key's password: a root 0600 file until `down` (a reconnect may need it again).
    if !ctx.secrets.keypass.is_empty() {
        let mut kp = zeroize::Zeroizing::new(ctx.secrets.keypass.to_vec());
        kp.push(b'\n');
        let _ = fsx::write_file(&run.join("askpass"), &kp, 0o600);
        let _ = fsx::chmod(&run.join("askpass"), 0o600);
        args.push("--askpass".into());
        args.push(run.join("askpass").display().to_string());
    }
    if !ctx.dry() {
        fsx::remove_file(&olog);
        fsx::remove_file(&PathBuf::from(format!("{}.off", olog.display())));
        let _ = fsx::write_file(&olog, b"", 0o600);
        let _ = fsx::chmod(&olog, 0o600);
    }
    prepare_ui(ctx)?;
    // Relative paths of the config resolve against the root-only run directory.
    if !is_dir(&run) {
        return Err(fail(ctx, tr("Cannot enter the run directory", &[])));
    }
    let mut cmd = Cmd::new(&ovpn).args(&args);
    cmd.cwd = Some(run.clone());
    if !ctx.run_direct(&cmd)? {
        return Err(fail(ctx, tr("Starting openvpn failed", &[])));
    }
    start_mgmt(ctx)?;
    if ctx.dry() {
        return Ok(());
    }
    wait_connected(ctx, &olog)
}

/// `OpenVPN 2.7.8 aarch64-apple-darwin…` (the first line of `openvpn --version`) → `(2, 7)`.
pub fn parse_version(out: &str) -> Option<(u32, u32)> {
    let rest = out.lines().next()?.strip_prefix("OpenVPN ")?;
    let mut parts = rest.split(|c: char| !c.is_ascii_digit());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

/// The `--dns-updown` wrapper's name in the run directory.
pub const DNS_UPDOWN_WRAPPER: &str = "dns-updown.sh";

/// The wrapper script: `exec <hook> hook ovpn-dns <run> <log>`, each path single-quoted. `None` for a path that
/// is empty or holds a quote, a newline or a NUL (never the case for the helper's own paths).
pub fn dns_updown_script(program: &str, run: &str, log: &str) -> Option<String> {
    let ok = |p: &str| !p.is_empty() && !p.contains(['\'', '\n', '\r', '\0']);
    if !ok(program) || !ok(run) || !ok(log) {
        return None;
    }
    Some(format!("#!/bin/sh\nexec '{program}' hook ovpn-dns '{run}' '{log}'\n"))
}

/// `--dns-updown` exists from OpenVPN 2.7 on; an unknown version gets the 2.6 behaviour.
pub fn dns_updown_supported(v: Option<(u32, u32)>) -> bool {
    v.is_some_and(|v| v >= (2, 7))
}

/// `<openvpn> --version` (it exits 1 by design, so only the output counts), at most 1 MB read.
fn openvpn_version(ctx: &Ctx, ovpn: &Path) -> Option<(u32, u32)> {
    let (_, out) = crate::macos::exec::capture(&Cmd::new(ovpn).arg("--version"), ctx.env_mode(), 1 << 20)?;
    parse_version(&String::from_utf8_lossy(&out))
}

/// The wait for the connect ([`ovpn_completed`]). While the bridge waits for authentication (`wait <unix time>`
/// in the root-only mgmt-status) the deadline moves (+15 s for the server), at most to `UP_TIMEOUT + MFA_MAX`.
fn wait_connected(ctx: &Ctx, olog: &Path) -> R {
    let run = ctx.run().to_path_buf();
    let masker = ctx.masker();
    let started = crate::macos::exec::now();
    let base = started + ctx.s.up_timeout as i64;
    let mut deadline = base;
    let hard = base + ctx.s.mfa_max as i64;
    loop {
        if !crate::macos::exec::sleep_ms(1000, true) {
            ctx.check_term()?;
        }
        flush_root_log(&ctx.log, olog, "", false, &masker);
        if ovpn_completed(&run) {
            return Ok(());
        }
        let st = mgmt_status(&run);
        mgmt_fail(ctx, st.as_deref())?;
        if let Some(w) = st.as_deref().and_then(|s| s.strip_prefix("wait ")).and_then(|n| n.parse::<i64>().ok()) {
            deadline = deadline.max(w + 15).min(hard);
        }
        // A dynamic challenge (AUTH_FAILED,CRV1:…) and AUTH_FAILED,TEMP are not final.
        if log::ovpn_auth_failed_file(olog) {
            return Err(fail(ctx, tr("Authentication failed (AUTH_FAILED)", &[])));
        }
        // Without the bridge openvpn would wait forever in the hold / password state.
        if !mgmt_alive(&fsx::cat(&run.join("mgmt.pid"))) {
            mgmt_fail(ctx, mgmt_status(&run).as_deref())?;
            return Err(fail(ctx, tr("The management bridge stopped (details in the log)", &[])));
        }
        if is_file(&run.join("pid")) && !ovpn_alive(&fsx::cat(&run.join("pid"))) {
            mgmt_fail(ctx, mgmt_status(&run).as_deref())?;
            let last = masker.line(&log::ovpn_last_line_file(olog));
            return Err(fail(ctx, format!("{} {}", tr("openvpn exited:", &[]), String::from_utf8_lossy(&last))));
        }
        if crate::macos::exec::now() >= deadline {
            break;
        }
    }
    if deadline > base {
        return Err(fail(ctx, tr("Timed out waiting for authentication", &[])));
    }
    let t = ctx.s.up_timeout.to_string();
    Err(fail(ctx, tr("Timed out: the connection was not established within %@ s", &[&t])))
}

/// `cleanup_openvpn`: `Ok(true)` if no openvpn is left running.
pub fn cleanup(ctx: &Ctx) -> bool {
    if ctx.dry() {
        return true;
    }
    let run = ctx.run().to_path_buf();
    let pid = fsx::cat(&run.join("pid"));
    let mut ok = true;
    if ovpn_alive(&pid) {
        ctx.log.cmd(&format!("kill {pid}"));
        procs::signal(&pid, crate::macos::sys::SIGTERM);
        for _ in 0..10 {
            if !ovpn_alive(&pid) {
                break;
            }
            crate::macos::exec::sleep_ms(1000, false);
        }
        if ovpn_alive(&pid) {
            ctx.log.cmd(&format!("kill -9 {pid}"));
            procs::signal(&pid, crate::macos::sys::SIGKILL);
            crate::macos::exec::sleep_ms(1000, false);
        }
        ok = !ovpn_alive(&pid);
    }
    // If the down hook did not run (e.g. kill -9), DNS is restored here.
    ctx.dns_restore();
    flush_root_log(&ctx.log, &run.join("openvpn.log"), "", false, &ctx.masker());
    stop_mgmt(ctx);
    for f in ["auth", "askpass", "mgmt-creds", "mgmt-resp", "mgmt-status"] {
        fsx::remove_file(&run.join(f));
    }
    fsx::remove_file(&ctx.s.ui_base.join(format!("{}.json", ctx.id)));
    ok
}

/// `down_openvpn`
pub fn down(ctx: &mut Ctx) -> R<bool> {
    if !is_dir(ctx.run()) {
        ctx.no_running();
        return Ok(true);
    }
    Ok(cleanup(ctx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_parse() {
        assert_eq!(
            parse_version("OpenVPN 2.7.8 aarch64-apple-darwin25.0.0 [SSL (OpenSSL)]\nlibrary versions"),
            Some((2, 7))
        );
        assert_eq!(parse_version("OpenVPN 2.6.14 x86_64-apple-darwin"), Some((2, 6)));
        assert_eq!(parse_version("OpenVPN 2.10_git"), Some((2, 10)));
        assert_eq!(parse_version("Options error: x"), None);
        assert_eq!(parse_version(""), None);
    }

    #[test]
    fn dns_updown_wrapper_quotes_the_paths_and_refuses_odd_ones() {
        assert_eq!(
            dns_updown_script("/usr/local/libexec/macvpn/mvpn", "/var/run/macvpn/X", "/var/log/macvpn/X.log")
                .as_deref(),
            Some(
                "#!/bin/sh\nexec '/usr/local/libexec/macvpn/mvpn' hook ovpn-dns '/var/run/macvpn/X' '/var/log/macvpn/X.log'\n"
            )
        );
        assert!(dns_updown_script("/a", "/b'c", "/d").is_none());
        assert!(dns_updown_script("/a", "/b", "/d\nx").is_none());
        assert!(dns_updown_script("/a", "/b", "").is_none());
    }

    #[test]
    fn dns_updown_only_from_2_7() {
        assert!(!dns_updown_supported(None));
        assert!(!dns_updown_supported(Some((2, 6))));
        assert!(dns_updown_supported(Some((2, 7))));
        assert!(dns_updown_supported(Some((3, 0))));
    }
}

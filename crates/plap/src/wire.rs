//! The WinVPN Service's wire format as the DLL needs it (core `service_proto`, hand-written here so LogonUI does
//! not load the core library; `tests/wire.rs` checks both against each other) and the `prelogon-*` answers' lines
//! (plan R1).
//!
//! ```text
//! request:  winvpn 1\n args <n>\n <arg>\n × n  body <len>\n <len bytes>
//! response: winvpn 1\n exit <code>\n stdout <len>\n <bytes> stderr <len>\n <bytes>
//! ```

use zeroize::Zeroizing;

/// The service's pipe.
pub const PIPE_NAME: &str = r"\\.\pipe\WinVPN";
/// The longest answer the DLL reads (the list of a full folder fits many times).
pub const ANSWER_MAX: usize = 256 * 1024;

/// A request's bytes (zeroed on drop: the body can hold secrets).
pub fn encode_request(args: &[&str], body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(64 + body.len()));
    out.extend_from_slice(b"winvpn 1\n");
    out.extend_from_slice(format!("args {}\n", args.len()).as_bytes());
    for a in args {
        out.extend_from_slice(a.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(format!("body {}\n", body.len()).as_bytes());
    out.extend_from_slice(body);
    out
}

/// A parsed answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The exit code (0: success, 1: failure, 2: usage error).
    pub code: i32,
    /// The answer's text (UTF-8, lossy).
    pub stdout: String,
    /// The failure message, in the request's language.
    pub stderr: String,
}

/// A complete answer; `None` while incomplete or when malformed.
pub fn parse_response(buf: &[u8]) -> Option<Answer> {
    let rest = buf.strip_prefix(b"winvpn 1\n")?;
    let (code, rest) = number_line(rest, "exit")?;
    let (stdout, rest) = part(rest, "stdout")?;
    let (stderr, rest) = part(rest, "stderr")?;
    if !rest.is_empty() {
        return None;
    }
    Some(Answer { code: i32::try_from(code).ok()?, stdout, stderr })
}

fn number_line<'a>(buf: &'a [u8], word: &str) -> Option<(i64, &'a [u8])> {
    let end = buf.iter().position(|&b| b == b'\n')?;
    let line = std::str::from_utf8(&buf[..end]).ok()?;
    let value = line.strip_prefix(word)?.strip_prefix(' ')?.parse().ok()?;
    Some((value, &buf[end + 1..]))
}

fn part<'a>(buf: &'a [u8], word: &str) -> Option<(String, &'a [u8])> {
    let (len, rest) = number_line(buf, word)?;
    let len = usize::try_from(len).ok()?;
    let bytes = rest.get(..len)?;
    Some((String::from_utf8_lossy(bytes).into_owned(), &rest[len..]))
}

/// A field of a tile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    /// The VPN user name (`user`).
    User,
    /// The VPN password (`password`).
    Password,
    /// The private key's password (`keypass`).
    KeyPass,
    /// A static challenge's one-time code (`code`).
    Code,
}

impl FieldKind {
    fn parse(word: &str) -> Option<FieldKind> {
        match word {
            "user" => Some(FieldKind::User),
            "password" => Some(FieldKind::Password),
            "keypass" => Some(FieldKind::KeyPass),
            "code" => Some(FieldKind::Code),
            _ => None,
        }
    }

    /// The up body's key.
    fn key(self) -> &'static str {
        match self {
            FieldKind::User => "username=",
            FieldKind::Password => "password=",
            FieldKind::KeyPass => "keypass=",
            FieldKind::Code => "otp=",
        }
    }
}

/// One config of `prelogon-list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedConfig {
    /// The config file's stable id (16 lower-case hex digits).
    pub file_id: String,
    /// The tile's title (the file name without its extension).
    pub name: String,
    /// The fields the tile asks for, in display order.
    pub fields: Vec<FieldKind>,
    /// A static challenge: (echo, text).
    pub challenge: Option<(bool, String)>,
}

/// `prelogon-list`'s answer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listing {
    /// Why nothing can be listed (unsafe or unreadable folder), already translated.
    pub problem: Option<String>,
    /// The running connection's file id and phase word.
    pub active: Option<(String, String)>,
    /// The configs, in the service's order.
    pub configs: Vec<ListedConfig>,
}

fn is_file_id(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parses `prelogon-list`'s stdout; `None` for another format version or a malformed line.
pub fn parse_list(stdout: &str) -> Option<Listing> {
    let mut lines = stdout.lines();
    if lines.next()? != "prelogon 1" {
        return None;
    }
    let mut out = Listing::default();
    for line in lines {
        let (word, rest) = line.split_once(' ')?;
        match word {
            "problem" => out.problem = Some(rest.to_string()),
            "active" => {
                let (id, phase) = rest.split_once(' ')?;
                if !is_file_id(id) {
                    return None;
                }
                out.active = Some((id.to_string(), phase.to_string()));
            }
            "config" => {
                let mut parts = rest.splitn(3, ' ');
                let (id, fields, name) = (parts.next()?, parts.next()?, parts.next()?);
                if !is_file_id(id) || name.is_empty() {
                    return None;
                }
                let fields = if fields == "-" {
                    Vec::new()
                } else {
                    fields.split(',').map(FieldKind::parse).collect::<Option<Vec<_>>>()?
                };
                out.configs.push(ListedConfig {
                    file_id: id.to_string(),
                    name: name.to_string(),
                    fields,
                    challenge: None,
                });
            }
            "challenge" => {
                let mut parts = rest.splitn(3, ' ');
                let (id, echo, text) = (parts.next()?, parts.next()?, parts.next().unwrap_or(""));
                let echo = match echo {
                    "0" => false,
                    "1" => true,
                    _ => return None,
                };
                let config = out.configs.iter_mut().find(|c| c.file_id == id)?;
                config.challenge = Some((echo, text.to_string()));
            }
            _ => return None,
        }
    }
    Some(out)
}

/// `prelogon-status`'s answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// No pre-logon connection.
    Idle,
    /// Starting, or waiting for the server.
    Connecting,
    /// The tunnel is up.
    Connected,
    /// The server asks for a code: `echo` whether it may be shown, `text` its prompt.
    NeedsResponse {
        /// Whether the code may be shown while typed.
        echo: bool,
        /// The prompt, already translated when the server gave none.
        text: String,
    },
    /// The attempt failed (the reason, already translated).
    Failed(String),
}

/// Parses `prelogon-status`'s stdout.
pub fn parse_status(stdout: &str) -> Option<Status> {
    let line = stdout.strip_suffix('\n').unwrap_or(stdout);
    match line {
        "idle" => return Some(Status::Idle),
        "connecting" => return Some(Status::Connecting),
        "connected" => return Some(Status::Connected),
        _ => {}
    }
    if let Some(rest) = line.strip_prefix("needs-response ") {
        let (echo, text) = rest.split_once(' ').unwrap_or((rest, ""));
        return match echo {
            "0" => Some(Status::NeedsResponse { echo: false, text: text.to_string() }),
            "1" => Some(Status::NeedsResponse { echo: true, text: text.to_string() }),
            _ => None,
        };
    }
    line.strip_prefix("failed ").map(|t| Status::Failed(t.to_string()))
}

/// Whether `b` stays in a body line (line breaks and NULs would split or end it).
fn kept(b: &u8) -> bool {
    !matches!(b, b'\n' | b'\r' | 0)
}

/// The `prelogon-up` body: one line per field, line breaks and NULs removed from the values.
pub fn up_body(values: &[(FieldKind, &str)]) -> Zeroizing<Vec<u8>> {
    let size = values.iter().map(|(f, v)| f.key().len() + v.bytes().filter(kept).count() + 1).sum();
    // One allocation of the final size: a growing buffer would free unwiped copies of the secrets.
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    for (field, value) in values {
        out.extend_from_slice(field.key().as_bytes());
        out.extend(value.bytes().filter(kept));
        out.push(b'\n');
    }
    out
}

/// The `prelogon-respond` body.
pub fn respond_body(code: &str) -> Zeroizing<Vec<u8>> {
    const KEY: &[u8] = b"response=";
    // Pre-sized (key, code, line end) for the same reason as `up_body`.
    let mut out = Zeroizing::new(Vec::with_capacity(KEY.len() + code.len() + 1));
    out.extend_from_slice(KEY);
    out.extend(code.bytes().filter(kept));
    out.push(b'\n');
    out
}

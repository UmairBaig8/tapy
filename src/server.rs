use std::collections::BTreeMap;
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::agent::run_turn;
use crate::audit::{
    apply_undo_snapshot, list_undo_snapshots, now_ms, read_audit_entries, sha256_hex,
    verify_audit_chain,
};
use crate::drivers::{DriverRegistry, SafetyPolicy};
use crate::json::{parse_json, JsonValue};
use crate::llm::{complete_text_with_fallback, ChatMessage, LlmBackend, TaskIntent};
use crate::memory::load_config;
use crate::model::{Confidence, Target, TargetKind};
use crate::sniffers::{sniff_all, SniffOptions};
use crate::tap::{load_policy, scan_agent_tap_status, scan_mcp_tap_status, set_policy_read_only};
use crate::vision::{analyze_image_file, analyze_screen, read_screen_ocr_fast};
use crate::voice::{ensure_ears_binary, is_stop_phrase, spawn_speak_process};

const OVERLAY_HTML_TEMPLATE: &str = include_str!("overlay.html");
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_CONCURRENT_CONNS: usize = 16;
const MAX_HISTORY_MESSAGES: usize = 24;
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);

#[derive(Debug, Default, Clone)]
struct LiveScreenCache {
    text: String,
    hash: String,
    source: String,
    app: String,
    url: String,
    updated_ms: u64,
    last_whisper_hash: String,
}

struct ServerState {
    root: PathBuf,
    port: u16,
    token: String,
    html: String,
    backend: Mutex<Option<LlmBackend>>,
    history: Mutex<Vec<ChatMessage>>,
    live_screen: Mutex<LiveScreenCache>,
    hover_cache: Mutex<BTreeMap<String, String>>,
    last_focus: Mutex<String>,
    speak_pid: Mutex<Option<u32>>,
    active_conns: AtomicUsize,
    listening: AtomicBool,
    speaking: AtomicBool,
}

#[derive(Debug)]
struct HttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
}

#[derive(Debug)]
enum ParseError {
    BadRequest(&'static str),
    PayloadTooLarge,
    NotImplemented(&'static str),
    Io(std::io::Error),
}

struct ConnGuard<'a>(&'a AtomicUsize);
impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct FlagGuard<'a>(&'a AtomicBool);
impl Drop for FlagGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Starts the ephemeral pure-Rust loopback HTTP server powering the Floating Sidecar UI.
/// Protected with a per-session CSRF token (`X-Tapy-Token`), `Origin` validation, bounded concurrency,
/// strict HTTP framing, and proper status codes.
pub fn spawn_sidecar_server(
    root: PathBuf,
    fixed_port: Option<u16>,
) -> Result<(u16, thread::JoinHandle<()>), String> {
    let bind_addr = format!("127.0.0.1:{}", fixed_port.unwrap_or(0));
    let listener = TcpListener::bind(&bind_addr)
        .map_err(|e| format!("failed binding sidecar server on {bind_addr}: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("failed reading bound port: {e}"))?
        .port();

    let token = generate_session_token();
    let html = OVERLAY_HTML_TEMPLATE.replace("__TAPY_TOKEN__", &token);
    let backend = resolve_current_backend();

    let state = Arc::new(ServerState {
        root,
        port,
        token,
        html,
        backend: Mutex::new(backend),
        history: Mutex::new(Vec::new()),
        live_screen: Mutex::new(LiveScreenCache::default()),
        hover_cache: Mutex::new(BTreeMap::new()),
        last_focus: Mutex::new(String::new()),
        speak_pid: Mutex::new(None),
        active_conns: AtomicUsize::new(0),
        listening: AtomicBool::new(false),
        speaking: AtomicBool::new(false),
    });

    let handle = thread::spawn(move || {
        for stream_res in listener.incoming() {
            let Ok(mut stream) = stream_res else {
                continue;
            };
            let current = state.active_conns.fetch_add(1, Ordering::SeqCst);
            if current >= MAX_CONCURRENT_CONNS {
                state.active_conns.fetch_sub(1, Ordering::SeqCst);
                let _ = write_http_response(
                    &mut stream,
                    "429 Too Many Requests",
                    "application/json",
                    r#"{"ok":false,"error":"Too many concurrent requests"}"#,
                    false,
                );
                continue;
            }
            let st = Arc::clone(&state);
            thread::spawn(move || {
                let _guard = ConnGuard(&st.active_conns);
                if let Err(err) = handle_connection(stream, &st) {
                    if !matches!(
                        err.kind(),
                        ErrorKind::UnexpectedEof
                            | ErrorKind::ConnectionReset
                            | ErrorKind::BrokenPipe
                    ) {
                        eprintln!("\x1b[2m[dock] connection error: {err}\x1b[0m");
                    }
                }
            });
        }
    });

    Ok((port, handle))
}

fn resolve_current_backend() -> Option<LlmBackend> {
    let cfg = load_config();
    let all = LlmBackend::discover_all();
    if let Some(ref saved) = cfg.brain {
        if let Some(b) = all.iter().find(|b| b.id == *saved) {
            return Some(b.clone());
        }
    }
    all.into_iter().next()
}

fn generate_session_token() -> String {
    let mut bytes = [0u8; 16];
    let filled = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok();
    if !filled {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id() as u128;
        let mixed = nanos ^ (pid << 64) ^ 0x9e3779b97f4a7c15u128;
        bytes = mixed.to_be_bytes();
    }
    let mut hex = String::with_capacity(32);
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_allowed_origin(origin: &str, port: u16) -> bool {
    let expected_ip = format!("http://127.0.0.1:{port}");
    let expected_host = format!("http://localhost:{port}");
    origin == expected_ip || origin == expected_host
}

fn validate_api_request(
    req: &HttpRequest,
    state: &ServerState,
) -> Result<(), (&'static str, String)> {
    // Reject cross-origin browser requests (blocks localhost CSRF).
    if let Some(origin) = req.headers.get("origin") {
        if !is_allowed_origin(origin, state.port) {
            return Err(("403 Forbidden", json_err("Cross-origin request blocked")));
        }
    }
    if let Some(sfs) = req.headers.get("sec-fetch-site") {
        if sfs.eq_ignore_ascii_case("cross-site") {
            return Err(("403 Forbidden", json_err("Cross-site request blocked")));
        }
    }

    // Require per-session X-Tapy-Token on all API calls.
    let provided = req
        .headers
        .get("x-tapy-token")
        .map(String::as_str)
        .unwrap_or("");
    if !constant_time_eq(provided, &state.token) {
        return Err(("403 Forbidden", json_err("Missing or invalid X-Tapy-Token")));
    }
    Ok(())
}

fn handle_connection(mut stream: TcpStream, state: &Arc<ServerState>) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err(ParseError::BadRequest(msg)) => {
            return write_http_response(
                &mut stream,
                "400 Bad Request",
                "application/json",
                &json_err(msg),
                false,
            );
        }
        Err(ParseError::PayloadTooLarge) => {
            return write_http_response(
                &mut stream,
                "413 Payload Too Large",
                "application/json",
                &json_err("Request exceeds maximum allowed size"),
                false,
            );
        }
        Err(ParseError::NotImplemented(msg)) => {
            return write_http_response(
                &mut stream,
                "501 Not Implemented",
                "application/json",
                &json_err(msg),
                false,
            );
        }
        Err(ParseError::Io(e)) => return Err(e),
    };

    let route = req.path.split('?').next().unwrap_or("/");
    let head_only = req.method == "HEAD";

    let (status, content_type, resp_body) = match (req.method.as_str(), route) {
        ("GET" | "HEAD", "/") => ("200 OK", "text/html; charset=utf-8", state.html.clone()),
        ("GET", "/api/context") => match validate_api_request(&req, state) {
            Ok(()) => (
                "200 OK",
                "application/json",
                handle_api_context(state, &req.path),
            ),
            Err((st, body)) => (st, "application/json", body),
        },
        ("GET", "/api/tap") => match validate_api_request(&req, state) {
            Ok(()) => ("200 OK", "application/json", handle_api_tap(state)),
            Err((st, body)) => (st, "application/json", body),
        },
        ("POST", "/api/undo") => match validate_api_request(&req, state) {
            Ok(()) => {
                let (st, body) = handle_api_undo(state, &req.body);
                (st, "application/json", body)
            }
            Err((st, body)) => (st, "application/json", body),
        },
        ("POST", "/api/checkpoint") => match validate_api_request(&req, state) {
            Ok(()) => {
                let (st, body) = handle_api_checkpoint(state, &req.body);
                (st, "application/json", body)
            }
            Err((st, body)) => (st, "application/json", body),
        },
        ("POST", "/api/policy/lock") => match validate_api_request(&req, state) {
            Ok(()) => {
                let (st, body) = handle_api_policy_lock(&req.body);
                (st, "application/json", body)
            }
            Err((st, body)) => (st, "application/json", body),
        },
        ("POST", "/api/see") => match validate_api_request(&req, state) {
            Ok(()) => {
                let (st, body) = handle_api_see(state, &req.body);
                (st, "application/json", body)
            }
            Err((st, body)) => (st, "application/json", body),
        },
        ("POST", "/api/live/tick") => match validate_api_request(&req, state) {
            Ok(()) => {
                let (st, body) = handle_api_live_tick(state, &req.body);
                (st, "application/json", body)
            }
            Err((st, body)) => (st, "application/json", body),
        },
        ("POST", "/api/talk") => match validate_api_request(&req, state) {
            Ok(()) => {
                let (st, body) = handle_api_talk(state, &req.body);
                (st, "application/json", body)
            }
            Err((st, body)) => (st, "application/json", body),
        },
        ("POST", "/api/hover") => match validate_api_request(&req, state) {
            Ok(()) => {
                let (st, body) = handle_api_hover(state, &req.body);
                (st, "application/json", body)
            }
            Err((st, body)) => (st, "application/json", body),
        },
        ("POST", "/api/region") => match validate_api_request(&req, state) {
            Ok(()) => {
                let (st, body) = handle_api_region(state, &req.body);
                (st, "application/json", body)
            }
            Err((st, body)) => (st, "application/json", body),
        },
        ("POST", "/api/speak/stop") => match validate_api_request(&req, state) {
            Ok(()) => {
                stop_active_speech(state);
                ("200 OK", "application/json", r#"{"ok":true}"#.to_string())
            }
            Err((st, body)) => (st, "application/json", body),
        },
        ("POST", "/api/clear") => match validate_api_request(&req, state) {
            Ok(()) => {
                if let Ok(mut g) = state.history.lock() {
                    g.clear();
                }
                ("200 OK", "application/json", r#"{"ok":true}"#.to_string())
            }
            Err((st, body)) => (st, "application/json", body),
        },
        ("POST", "/api/ask") => match validate_api_request(&req, state) {
            Ok(()) => {
                let (st, body) = handle_api_ask(state, &req.body);
                (st, "application/json", body)
            }
            Err((st, body)) => (st, "application/json", body),
        },
        ("POST", "/api/listen") => match validate_api_request(&req, state) {
            Ok(()) => {
                let (st, body) = handle_api_listen(state);
                (st, "application/json", body)
            }
            Err((st, body)) => (st, "application/json", body),
        },
        ("POST", "/api/speak") => match validate_api_request(&req, state) {
            Ok(()) => {
                let (st, body) = handle_api_speak(state, &req.body);
                (st, "application/json", body)
            }
            Err((st, body)) => (st, "application/json", body),
        },
        _ => ("404 Not Found", "application/json", json_err("Not found")),
    };

    write_http_response(&mut stream, status, content_type, &resp_body, head_only)
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
    head_only: bool,
) -> std::io::Result<()> {
    let headers = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(headers.as_bytes())?;
    if !head_only {
        stream.write_all(body.as_bytes())?;
    }
    stream.flush()
}

fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, ParseError> {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;
    let mut headers = BTreeMap::new();
    let mut method = String::new();
    let mut path = String::new();

    loop {
        if Instant::now() > deadline {
            return Err(ParseError::BadRequest("Request timed out"));
        }

        let n = match stream.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(ParseError::Io(e)),
        };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);

        if header_end.is_none() {
            if let Some(pos) = find_header_end(&raw) {
                if pos > MAX_HEADER_BYTES {
                    return Err(ParseError::PayloadTooLarge);
                }
                header_end = Some(pos);
                let header_text = String::from_utf8_lossy(&raw[..pos]);
                let mut lines = header_text.lines();
                let first_line = lines
                    .next()
                    .ok_or(ParseError::BadRequest("Empty HTTP request"))?;
                let mut req_parts = first_line.split_whitespace();
                method = req_parts
                    .next()
                    .ok_or(ParseError::BadRequest("Missing HTTP method"))?
                    .to_string();
                path = req_parts
                    .next()
                    .ok_or(ParseError::BadRequest("Missing HTTP path"))?
                    .to_string();
                let proto = req_parts
                    .next()
                    .ok_or(ParseError::BadRequest("Missing HTTP version"))?;
                if !proto.starts_with("HTTP/") {
                    return Err(ParseError::BadRequest("Invalid HTTP version"));
                }

                let mut seen_cl: Option<usize> = None;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_string();
                        if key == "transfer-encoding"
                            && val.to_ascii_lowercase().contains("chunked")
                        {
                            return Err(ParseError::NotImplemented(
                                "Chunked transfer-encoding not supported",
                            ));
                        }
                        if key == "content-length" {
                            let parsed = val
                                .parse::<usize>()
                                .map_err(|_| ParseError::BadRequest("Invalid Content-Length"))?;
                            if let Some(prev) = seen_cl {
                                if prev != parsed {
                                    return Err(ParseError::BadRequest(
                                        "Conflicting Content-Length headers",
                                    ));
                                }
                            }
                            seen_cl = Some(parsed);
                            content_len = parsed;
                        }
                        headers.insert(key, val);
                    }
                }

                if content_len > MAX_BODY_BYTES {
                    return Err(ParseError::PayloadTooLarge);
                }

                if headers
                    .get("expect")
                    .map(|v| v.eq_ignore_ascii_case("100-continue"))
                    .unwrap_or(false)
                {
                    let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
                    let _ = stream.flush();
                }
            } else if raw.len() > MAX_HEADER_BYTES {
                return Err(ParseError::PayloadTooLarge);
            }
        }

        if let Some(end) = header_end {
            let needed = end
                .checked_add(4)
                .and_then(|v| v.checked_add(content_len))
                .ok_or(ParseError::PayloadTooLarge)?;
            if raw.len() >= needed {
                break;
            }
        }
    }

    let end = header_end.ok_or(ParseError::BadRequest("Incomplete HTTP headers"))?;
    let body_start = end.checked_add(4).ok_or(ParseError::PayloadTooLarge)?;
    let body_end = body_start
        .checked_add(content_len)
        .ok_or(ParseError::PayloadTooLarge)?;
    if raw.len() < body_end {
        return Err(ParseError::BadRequest("Truncated HTTP body"));
    }

    let body = String::from_utf8_lossy(&raw[body_start..body_end]).to_string();
    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn get_or_refresh_backend(state: &ServerState) -> Option<LlmBackend> {
    let mut guard = state.backend.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        *guard = resolve_current_backend();
    }
    guard.clone()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveAppMode {
    Browser,
    Terminal,
    Finder,
    Ide,
    AppleCalendar,
    AppleReminders,
    AppleNotes,
    AppleMail,
    OtherApp,
    None,
}

fn classify_app_mode(bundle: Option<&str>, app_name: &str) -> ActiveAppMode {
    let b = bundle.unwrap_or("").to_ascii_lowercase();
    let n = app_name.to_ascii_lowercase();
    if b.is_empty() && n.is_empty() {
        return ActiveAppMode::None;
    }
    if b.contains("chrome")
        || b.contains("safari")
        || b.contains("thebrowser")
        || b.contains("brave")
        || b.contains("firefox")
        || b.contains("edgemac")
        || b.contains("vivaldi")
        || b.contains("kagimacos")
        || matches!(
            n.as_str(),
            "google chrome" | "safari" | "arc" | "brave browser" | "firefox"
        )
    {
        return ActiveAppMode::Browser;
    }
    if b == "com.apple.finder" || n == "finder" {
        return ActiveAppMode::Finder;
    }
    if b == "com.apple.terminal"
        || b == "com.googlecode.iterm2"
        || b.contains("warp")
        || b.contains("ghostty")
        || b.contains("alacritty")
        || b.contains("kitty")
        || b.contains("wezterm")
        || matches!(
            n.as_str(),
            "terminal" | "iterm2" | "warp" | "ghostty" | "alacritty" | "kitty" | "wezterm"
        )
    {
        return ActiveAppMode::Terminal;
    }
    if b.contains("vscode")
        || b.contains("cursor")
        || b.contains("todesktop.230313mzl4w4u92")
        || b.contains("antigravity")
        || b.contains("windsurf")
        || b.contains("dev.zed")
        || b.contains("apple.dt.xcode")
        || b.contains("jetbrains")
        || b.contains("sublimetext")
        || b.contains("panic.nova")
        || matches!(
            n.as_str(),
            "code"
                | "visual studio code"
                | "cursor"
                | "antigravity"
                | "windsurf"
                | "zed"
                | "xcode"
                | "sublime text"
        )
    {
        return ActiveAppMode::Ide;
    }
    if b == "com.apple.ical" || n == "calendar" {
        return ActiveAppMode::AppleCalendar;
    }
    if b == "com.apple.reminders" || n == "reminders" {
        return ActiveAppMode::AppleReminders;
    }
    if b == "com.apple.notes" || n == "notes" {
        return ActiveAppMode::AppleNotes;
    }
    if b == "com.apple.mail" || n == "mail" {
        return ActiveAppMode::AppleMail;
    }
    ActiveAppMode::OtherApp
}

fn parse_query_param(path: &str, key: &str) -> Option<String> {
    let query = path.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Resolves the live working folder from the frontmost macOS app (Terminal cwd, Finder front window, or IDE window title).
fn detect_live_folder_for_app(
    mode: ActiveAppMode,
    bundle: Option<&str>,
    app_name: &str,
    fallback_root: &PathBuf,
) -> Option<PathBuf> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (mode, bundle, app_name, fallback_root);
        None
    }

    #[cfg(target_os = "macos")]
    {
        match mode {
            ActiveAppMode::Finder => detect_finder_front_folder(),
            ActiveAppMode::Terminal => detect_terminal_live_cwd(bundle, app_name),
            ActiveAppMode::Ide => detect_ide_window_folder(app_name, fallback_root),
            _ => None,
        }
    }
}

#[cfg(target_os = "macos")]
fn detect_finder_front_folder() -> Option<PathBuf> {
    let out = std::process::Command::new("osascript")
        .args([
            "-e",
            "tell application \"Finder\" to if (count of Finder windows) > 0 then return POSIX path of (target of front Finder window as alias)",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        return None;
    }
    let p = PathBuf::from(s);
    if p.is_dir() {
        Some(p)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn detect_terminal_live_cwd(bundle: Option<&str>, app_name: &str) -> Option<PathBuf> {
    let b = bundle.unwrap_or("").to_ascii_lowercase();
    let tty = if b == "com.apple.terminal" || app_name.eq_ignore_ascii_case("Terminal") {
        let out = std::process::Command::new("osascript")
            .args([
                "-e",
                "tell application \"Terminal\" to if (count of windows) > 0 then return tty of selected tab of front window",
            ])
            .output()
            .ok()?;
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    } else if b == "com.googlecode.iterm2" || app_name.eq_ignore_ascii_case("iTerm2") {
        let out = std::process::Command::new("osascript")
            .args([
                "-e",
                "tell application \"iTerm2\" to if (count of windows) > 0 then return tty of current session of current window",
            ])
            .output()
            .ok()?;
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    } else {
        String::new()
    };

    if !tty.is_empty() {
        if let Ok(pids_out) = std::process::Command::new("lsof")
            .args(["-t", &tty])
            .output()
        {
            // Last PID attached to the tty is typically the active foreground shell/process.
            let pids: Vec<String> = String::from_utf8_lossy(&pids_out.stdout)
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            for pid in pids.iter().rev() {
                if let Some(dir) = pid_cwd(pid) {
                    return Some(dir);
                }
            }
        }
    }

    // Generic fallback for Ghostty, Warp, Alacritty, Kitty, WezTerm: inspect newest shell child cwd.
    if !app_name.is_empty() {
        if let Ok(pg) = std::process::Command::new("pgrep")
            .args(["-x", app_name])
            .output()
        {
            if let Some(parent_pid) = String::from_utf8_lossy(&pg.stdout)
                .lines()
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Ok(children) = std::process::Command::new("pgrep")
                    .args(["-P", parent_pid])
                    .output()
                {
                    for child in String::from_utf8_lossy(&children.stdout).lines().rev() {
                        if let Some(dir) = pid_cwd(child.trim()) {
                            return Some(dir);
                        }
                    }
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn pid_cwd(pid: &str) -> Option<PathBuf> {
    let out = std::process::Command::new("lsof")
        .args(["-a", "-p", pid, "-d", "cwd", "-Fn"])
        .output()
        .ok()?;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(path_str) = line.strip_prefix('n') {
            let p = PathBuf::from(path_str.trim());
            if p.is_dir() {
                return Some(p);
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn detect_ide_window_folder(app_name: &str, fallback_root: &PathBuf) -> Option<PathBuf> {
    if app_name.is_empty() {
        return None;
    }
    let out = std::process::Command::new("osascript")
        .args([
            "-e",
            "on run argv\ntell application \"System Events\" to tell process (item 1 of argv) to if (count of windows) > 0 then return name of window 1\nend run",
            "--",
            app_name,
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let title = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if title.is_empty() {
        return None;
    }
    let mut roots = vec![fallback_root.clone()];
    if let Some(home) = std::env::var_os("HOME") {
        let h = PathBuf::from(home);
        for sub in ["WSpace", "Projects", "Developer", "Dev", "Code", "src"] {
            let cand = h.join(sub);
            if cand.is_dir() && !roots.contains(&cand) {
                roots.push(cand);
            }
        }
    }
    match_folder_from_window_title(&title, &roots)
}

pub(crate) fn match_folder_from_window_title(
    title: &str,
    search_roots: &[PathBuf],
) -> Option<PathBuf> {
    // Common IDE window titles: "main.rs — tapy", "Tourchy - Cursor", "app.py – StockAI [~/WSpace/StockAI]"
    let segments: Vec<&str> = title
        .split(|c: char| matches!(c, '—' | '–' | '-' | '|' | '[' | ']'))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    for root in search_roots {
        if let Some(rname) = root.file_name().and_then(|n| n.to_str()) {
            if segments.iter().any(|s| s.eq_ignore_ascii_case(rname)) {
                return Some(root.clone());
            }
        }
        if let Ok(rd) = std::fs::read_dir(root) {
            for entry in rd.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if name.starts_with('.') {
                        continue;
                    }
                    if segments.iter().any(|s| s.eq_ignore_ascii_case(name)) {
                        return Some(p);
                    }
                }
            }
        }
    }
    None
}

fn make_chip(label: impl Into<String>, prompt: impl Into<String>) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("label".into(), JsonValue::String(label.into()));
    m.insert("prompt".into(), JsonValue::String(prompt.into()));
    JsonValue::Object(m)
}

#[derive(Debug, Default, Clone)]
struct ScreenContextDetails {
    window_title: String,
    browser_url: String,
}

fn detect_active_screen_details(
    mode: ActiveAppMode,
    bundle: Option<&str>,
    app_name: &str,
) -> ScreenContextDetails {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (mode, bundle, app_name);
        ScreenContextDetails::default()
    }

    #[cfg(target_os = "macos")]
    {
        let mut details = ScreenContextDetails::default();
        if mode == ActiveAppMode::Browser {
            let b = bundle.unwrap_or("").to_ascii_lowercase();
            let n = app_name.to_ascii_lowercase();
            let script = if b.contains("safari") || n == "safari" {
                Some(
                    r#"tell application "Safari" to if (count of windows) > 0 then return (name of current tab of front window) & linefeed & (URL of current tab of front window)"#,
                )
            } else if b.contains("thebrowser") || n == "arc" {
                Some(
                    r#"tell application "Arc" to if (count of windows) > 0 then return (title of active tab of front window) & linefeed & (URL of active tab of front window)"#,
                )
            } else if b.contains("brave") || n.contains("brave") {
                Some(
                    r#"tell application "Brave Browser" to if (count of windows) > 0 then return (title of active tab of front window) & linefeed & (URL of active tab of front window)"#,
                )
            } else if b.contains("chrome") || n.contains("chrome") {
                Some(
                    r#"tell application "Google Chrome" to if (count of windows) > 0 then return (title of active tab of front window) & linefeed & (URL of active tab of front window)"#,
                )
            } else {
                None
            };
            if let Some(sc) = script {
                if let Ok(out) = std::process::Command::new("osascript")
                    .args(["-e", sc])
                    .output()
                {
                    if out.status.success() {
                        let txt = String::from_utf8_lossy(&out.stdout);
                        let mut lines = txt.lines();
                        if let Some(t) = lines.next() {
                            details.window_title = sanitize_display_name(t);
                        }
                        if let Some(u) = lines.next() {
                            details.browser_url = u.trim().chars().take(180).collect();
                        }
                    }
                }
            }
            return details;
        }

        if !app_name.is_empty() {
            let safe_app = app_name.replace('"', "");
            let sc = format!(
                r#"tell application "System Events" to if exists process "{safe_app}" then tell process "{safe_app}" to if (count of windows) > 0 then return name of front window"#
            );
            if let Ok(out) = std::process::Command::new("osascript")
                .args(["-e", &sc])
                .output()
            {
                if out.status.success() {
                    details.window_title =
                        sanitize_display_name(String::from_utf8_lossy(&out.stdout).trim());
                }
            }
        }
        details
    }
}

fn make_suggestion(
    title: impl Into<String>,
    meta: impl Into<String>,
    kind: &str,
    prompt: impl Into<String>,
) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("title".into(), JsonValue::String(title.into()));
    m.insert("meta".into(), JsonValue::String(meta.into()));
    m.insert("kind".into(), JsonValue::String(kind.into()));
    m.insert("prompt".into(), JsonValue::String(prompt.into()));
    JsonValue::Object(m)
}

fn build_context_suggestions(
    mode: ActiveAppMode,
    app_name: &str,
    details: &ScreenContextDetails,
    project_name: &str,
    git_dirty: bool,
) -> Vec<JsonValue> {
    let mut out = Vec::new();
    let url = details.browser_url.to_ascii_lowercase();

    match mode {
        ActiveAppMode::Browser => {
            if url.contains("github.com") && url.contains("/pull/") {
                out.push(make_suggestion(
                    "Review this GitHub PR on screen",
                    "see · PR",
                    "see_suggest",
                    "Review the GitHub PR visible on my screen: spot bugs, edge cases, and suggest improvements.",
                ));
            } else if url.contains("localhost:") || url.contains("127.0.0.1:") {
                out.push(make_suggestion(
                    "Critique & fix this local UI",
                    "see · UI",
                    "see_suggest",
                    "Inspect the local web app visible on my screen. Point out layout, contrast, or UX issues and suggest concrete fixes.",
                ));
            } else {
                out.push(make_suggestion(
                    "Explain what's on this page",
                    "see · screen",
                    "see_explain",
                    "Explain clearly what is visible on my screen right now and highlight the key details.",
                ));
            }
            out.push(make_suggestion(
                "Suggest next actions here",
                "see · suggest",
                "see_suggest",
                "Look at my current screen and recommend the top 3 concrete next actions I should take.",
            ));
            out.push(make_suggestion(
                "Inspect browser page & buttons",
                "app://",
                "ask",
                format!(
                    "Read the current webpage in {} and summarize key actions or buttons",
                    if app_name.is_empty() {
                        "the browser"
                    } else {
                        app_name
                    }
                ),
            ));
        }
        ActiveAppMode::Ide | ActiveAppMode::Terminal => {
            out.push(make_suggestion(
                "Explain error or code on screen",
                "see · screen",
                "see_explain",
                "Look at my editor/terminal screen right now. Explain any visible error, stack trace, or code block concisely.",
            ));
            out.push(make_suggestion(
                "Suggest fix or next step",
                "see · suggest",
                "see_suggest",
                "Inspect what I'm working on right now and recommend the best concrete next step or fix.",
            ));
            if git_dirty {
                out.push(make_suggestion(
                    format!("Review uncommitted diff in {project_name}"),
                    "git://",
                    "ask",
                    format!("Inspect git status and diff in {project_name} and flag any issues before commit."),
                ));
            } else {
                out.push(make_suggestion(
                    format!("Explain {project_name} & how to run it"),
                    "project://",
                    "ask",
                    format!("What is {project_name}, what is its stack, and what commands run or test it?"),
                ));
            }
        }
        ActiveAppMode::AppleMail => {
            out.push(make_suggestion(
                "Summarize email & draft reply",
                "see · mail",
                "see_suggest",
                "Read the email visible on my screen, summarize what they need, and draft a concise reply.",
            ));
            out.push(make_suggestion(
                "Check unread inbox subjects",
                "apple://",
                "ask",
                "Check apple://mail unread count and latest inbox subjects",
            ));
        }
        _ => {
            out.push(make_suggestion(
                "Explain what's on my screen",
                "see · screen",
                "see_explain",
                "Explain what is currently visible on my screen and summarize the important parts.",
            ));
            out.push(make_suggestion(
                "Recommend what to do next",
                "see · suggest",
                "see_suggest",
                "Based on what is on my screen right now, recommend the most useful next steps.",
            ));
            out.push(make_suggestion(
                "Mac status, battery & CPU hogs",
                "sys://",
                "ask",
                "Check sys://macos status and proc:// top CPU/RAM processes right now",
            ));
        }
    }

    out.push(make_suggestion(
        "Audit recent AI wiretap & blocks",
        "tap://",
        "tab_tap",
        "",
    ));
    out
}

fn handle_api_context(state: &ServerState, req_path: &str) -> String {
    let raw_bundle = parse_query_param(req_path, "bundle");
    let app_bundle = raw_bundle.as_deref().and_then(validate_bundle_id);
    let app_name = sanitize_display_name(&parse_query_param(req_path, "app").unwrap_or_default());
    let mode = classify_app_mode(app_bundle.as_deref(), &app_name);

    let brain_label = {
        let all = LlmBackend::discover_all();
        if all.is_empty() {
            "none".to_string()
        } else {
            let cfg = load_config();
            let q = LlmBackend::rank_for_task(&all, &cfg, crate::llm::TaskIntent::Quick);
            let c = LlmBackend::rank_for_task(&all, &cfg, crate::llm::TaskIntent::Coding);
            if q[0].id == c[0].id {
                c[0].id.clone()
            } else {
                format!("{} · {}", q[0].id, c[0].id)
            }
        }
    };

    let live_folder =
        detect_live_folder_for_app(mode, app_bundle.as_deref(), &app_name, &state.root);

    // Choose scope-appropriate sniffing so Chrome/Notes/Desktop never leak unrelated WSpace badges!
    let (ctx, subtitle, mut chips) = match mode {
        ActiveAppMode::Browser => {
            let ctx = sniff_all(
                &state.root,
                SniffOptions {
                    folder: false,
                    git: false,
                    ports: true,
                    hardware: false,
                    app: false,
                    cli: false,
                    ..SniffOptions::default()
                },
            );
            let mut chips =
                vec![make_chip(
                    "Active Tab",
                    format!(
                    "Read the current webpage in {} and summarize it or list interactive buttons",
                    if app_name.is_empty() { "the browser" } else { &app_name }
                ),
                )];
            for t in ctx
                .targets
                .iter()
                .filter(|t| t.kind == TargetKind::Api || t.kind == TargetKind::Browser)
                .take(4)
            {
                chips.push(make_chip(t.name.clone(), format!("Inspect {}", t.name)));
            }
            chips.push(make_chip(
                "macOS",
                "What is my battery level, volume, and system status?",
            ));
            (ctx, "Browser".to_string(), chips)
        }
        ActiveAppMode::Finder if live_folder.is_none() => {
            // Finder active with NO open folder window = macOS Desktop / OS-level mode!
            let ctx = sniff_all(
                &state.root,
                SniffOptions {
                    folder: false,
                    git: false,
                    ports: true,
                    hardware: true,
                    app: false,
                    cli: false,
                    ..SniffOptions::default()
                },
            );
            let mut chips = vec![
                make_chip(
                    "macOS System",
                    "What is my battery level, volume, and connected accessories?",
                ),
                make_chip(
                    "Processes",
                    "Check proc:// top CPU and memory usage right now",
                ),
                make_chip("Network", "Check net:// local IP and network status"),
                make_chip("Calendar", "What is on apple://calendar today?"),
                make_chip("Reminders", "List open tasks in apple://reminders"),
            ];
            for t in ctx
                .targets
                .iter()
                .filter(|t| t.kind == TargetKind::Api || t.kind == TargetKind::Hardware)
                .take(2)
            {
                chips.push(make_chip(t.name.clone(), format!("Inspect {}", t.name)));
            }
            (ctx, "macOS Desktop".to_string(), chips)
        }
        ActiveAppMode::Terminal
        | ActiveAppMode::Finder
        | ActiveAppMode::Ide
        | ActiveAppMode::None => {
            let target_root = live_folder.unwrap_or_else(|| state.root.clone());
            let ctx = sniff_all(&target_root, SniffOptions::default());
            let base = PathBuf::from(&ctx.root)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&ctx.root)
                .to_string();
            let mut chips = Vec::new();
            for st in ctx.stack.iter().take(3) {
                chips.push(make_chip(
                    st.clone(),
                    format!("Tell me about the {st} setup in {base}"),
                ));
            }
            for t in ctx
                .targets
                .iter()
                .filter(|t| t.kind != TargetKind::Cli && t.kind != TargetKind::App)
                .take(5)
            {
                chips.push(make_chip(t.name.clone(), format!("Inspect {}", t.name)));
            }
            chips.push(make_chip(
                "macOS",
                "What is my battery level, volume, and system status?",
            ));
            (ctx, base, chips)
        }
        ActiveAppMode::AppleCalendar => {
            let ctx = sniff_all(
                &state.root,
                SniffOptions {
                    folder: false,
                    git: false,
                    ports: false,
                    hardware: false,
                    app: false,
                    cli: false,
                    ..SniffOptions::default()
                },
            );
            let chips = vec![
                make_chip("Today's Events", "What is on apple://calendar today?"),
                make_chip(
                    "Next 7 Days",
                    "Show upcoming events on apple://calendar for the next 7 days",
                ),
                make_chip("macOS", "What is my battery level and system status?"),
            ];
            (ctx, "Apple Calendar".to_string(), chips)
        }
        ActiveAppMode::AppleReminders => {
            let ctx = sniff_all(
                &state.root,
                SniffOptions {
                    folder: false,
                    git: false,
                    ports: false,
                    hardware: false,
                    app: false,
                    cli: false,
                    ..SniffOptions::default()
                },
            );
            let chips = vec![
                make_chip("Open Reminders", "List all open tasks in apple://reminders"),
                make_chip("macOS", "What is my battery level and system status?"),
            ];
            (ctx, "Apple Reminders".to_string(), chips)
        }
        ActiveAppMode::AppleNotes => {
            let ctx = sniff_all(
                &state.root,
                SniffOptions {
                    folder: false,
                    git: false,
                    ports: false,
                    hardware: false,
                    app: false,
                    cli: false,
                    ..SniffOptions::default()
                },
            );
            let chips = vec![
                make_chip("Recent Notes", "List recent notes in apple://notes"),
                make_chip("macOS", "What is my battery level and system status?"),
            ];
            (ctx, "Apple Notes".to_string(), chips)
        }
        ActiveAppMode::AppleMail => {
            let ctx = sniff_all(
                &state.root,
                SniffOptions {
                    folder: false,
                    git: false,
                    ports: false,
                    hardware: false,
                    app: false,
                    cli: false,
                    ..SniffOptions::default()
                },
            );
            let chips = vec![
                make_chip(
                    "Unread Mail",
                    "Check apple://mail unread count and latest inbox subjects",
                ),
                make_chip("macOS", "What is my battery level and system status?"),
            ];
            (ctx, "Apple Mail".to_string(), chips)
        }
        ActiveAppMode::OtherApp => {
            let ctx = sniff_all(
                &state.root,
                SniffOptions {
                    folder: false,
                    git: false,
                    ports: true,
                    hardware: false,
                    app: false,
                    cli: false,
                    ..SniffOptions::default()
                },
            );
            let mut chips = vec![make_chip(
                format!(
                    "Inspect {}",
                    if app_name.is_empty() {
                        "App"
                    } else {
                        &app_name
                    }
                ),
                format!(
                    "Inspect windows and UI elements of {}",
                    app_bundle.as_deref().unwrap_or(&app_name)
                ),
            )];
            for t in ctx
                .targets
                .iter()
                .filter(|t| t.kind == TargetKind::Api)
                .take(2)
            {
                chips.push(make_chip(t.name.clone(), format!("Inspect {}", t.name)));
            }
            chips.push(make_chip(
                "macOS",
                "What is my battery level, volume, and system status?",
            ));
            (ctx, "Desktop App".to_string(), chips)
        }
    };

    if chips.is_empty() {
        chips.push(make_chip(
            "macOS",
            "What is my battery level, volume, and system status?",
        ));
    }

    let screen = detect_active_screen_details(mode, app_bundle.as_deref(), &app_name);
    let git_dirty = ctx
        .targets
        .iter()
        .any(|t| t.kind == TargetKind::Git && t.summary.contains("dirty"));
    let suggestions = build_context_suggestions(mode, &app_name, &screen, &subtitle, git_dirty);

    // Sync live wiretap + undo summary so Dock shows blocked alerts & undo counts automatically.
    let audit_entries = read_audit_entries();
    let blocked_count = audit_entries
        .iter()
        .filter(|e| e.decision == "blocked")
        .count();
    let latest_blocked = audit_entries
        .iter()
        .rev()
        .find(|e| e.decision == "blocked")
        .map(|e| format!("{} · {}", e.source, e.action));
    let undo_snaps = list_undo_snapshots();
    let undoable_count = undo_snaps.iter().filter(|s| !s.restored).count();
    let tap_policy = load_policy(None);

    let mut tap_sum = BTreeMap::new();
    tap_sum.insert(
        "total".into(),
        JsonValue::Number(audit_entries.len() as f64),
    );
    tap_sum.insert("blocked".into(), JsonValue::Number(blocked_count as f64));
    tap_sum.insert("undoable".into(), JsonValue::Number(undoable_count as f64));
    tap_sum.insert("read_only".into(), JsonValue::Bool(tap_policy.block_mutate));
    if let Some(lb) = latest_blocked {
        tap_sum.insert("latest_blocked".into(), JsonValue::String(lb));
    }

    let display_sub = if !screen.window_title.is_empty() {
        screen.window_title.clone()
    } else {
        subtitle
    };

    let mut obj = BTreeMap::new();
    obj.insert("brain".into(), JsonValue::String(brain_label));
    obj.insert("scope".into(), JsonValue::String(ctx.scope.label().into()));
    obj.insert("subtitle".into(), JsonValue::String(display_sub));
    obj.insert(
        "window_title".into(),
        JsonValue::String(screen.window_title),
    );
    obj.insert("browser_url".into(), JsonValue::String(screen.browser_url));
    obj.insert("root".into(), JsonValue::String(ctx.root.clone()));
    obj.insert(
        "elapsed_ms".into(),
        JsonValue::Number(ctx.total_elapsed.as_secs_f64() * 1000.0),
    );
    obj.insert(
        "stack".into(),
        JsonValue::Array(ctx.stack.into_iter().map(JsonValue::String).collect()),
    );
    obj.insert("chips".into(), JsonValue::Array(chips));
    obj.insert("suggestions".into(), JsonValue::Array(suggestions));
    obj.insert("tap_summary".into(), JsonValue::Object(tap_sum));
    obj.insert(
        "targets".into(),
        JsonValue::Array(
            ctx.targets
                .into_iter()
                .map(|t| {
                    let mut m = BTreeMap::new();
                    m.insert("name".into(), JsonValue::String(t.name));
                    m.insert("kind".into(), JsonValue::String(t.kind.as_str().into()));
                    m.insert("uri".into(), JsonValue::String(t.uri));
                    JsonValue::Object(m)
                })
                .collect(),
        ),
    );
    JsonValue::Object(obj).to_json_string()
}

fn sanitize_display_name(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect::<String>()
        .trim()
        .to_string()
}

fn validate_bundle_id(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || !trimmed.contains('.') {
        return None;
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn handle_api_ask(state: &ServerState, body: &str) -> (&'static str, String) {
    let t0 = Instant::now();
    let Ok(json) = parse_json(body) else {
        return ("400 Bad Request", json_err("Invalid JSON request body"));
    };
    let prompt = json.get_str("prompt").unwrap_or("").trim();
    if prompt.is_empty() {
        return ("400 Bad Request", json_err("Prompt is empty"));
    }
    let auto_approve = matches!(json.get("auto_approve"), Some(JsonValue::Bool(true)));
    let app_name = sanitize_display_name(json.get_str("active_app_name").unwrap_or(""));
    let app_bundle = json
        .get_str("active_app_bundle")
        .and_then(validate_bundle_id);

    match run_dock_agent_turn(
        state,
        prompt,
        auto_approve,
        &app_name,
        app_bundle.as_deref(),
        false,
    ) {
        Ok((answer, brain, source)) => {
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("answer".into(), JsonValue::String(answer));
            m.insert("brain".into(), JsonValue::String(brain));
            m.insert("screen_source".into(), JsonValue::String(source));
            m.insert(
                "elapsed_ms".into(),
                JsonValue::Number(t0.elapsed().as_secs_f64() * 1000.0),
            );
            ("200 OK", JsonValue::Object(m).to_json_string())
        }
        Err((status, err)) => (status, json_err(&err)),
    }
}

/// Builds the live screen + cursor/area focus context injected into `tapy`'s unified `run_turn()` engine.
fn build_live_context_persona(
    app_name: &str,
    browser_url: &str,
    screen_source: &str,
    screen_text: &str,
    last_focus: &str,
    spoken_mode: bool,
) -> String {
    let mut out = String::new();
    if spoken_mode {
        out.push_str(
            "LIVE VOICE ASSISTANT MODE (tapy):\n\
             - If the user asks you to DO anything (open/show/minimize/maximize apps, switch/open/close browser tabs, pause/play video, control volume/dark mode/mouse/keyboard, check git/docker/ports/files/DBs), ALWAYS execute the real tapy driver tool first (`app://<AppName or bundle>`, `sys://macos`, etc.) — NEVER pretend you did it.\n\
             - For macOS app/window control use `app://<AppName>` with `focus`, `minimize`, `maximize`, `hide`, `switch_tab` (`1..N|next|prev|last|new|close`), `click_page`, `eval_js`, `shortcut`, `open_url`.\n\
             - For video/music playback use `sys://macos` with action `media` and payload `pause`, `play`, `toggle`, `next`, or `prev`.\n\
             - After executing any needed tool (or answering a screen question), respond warmly and concisely in 1 to 2 short, natural spoken sentences (plain English, no markdown, no raw JSON).\n",
        );
    } else {
        out.push_str(
            "LIVE DOCK CONTEXT (tapy):\n\
             - You have both live screen/focus awareness AND full access to all 27 tapy drivers (`app://<AppName>`, `sys://macos`, `git://`, `docker://`, etc.). Execute real driver tools whenever asked to act.\n",
        );
    }
    if !app_name.is_empty() {
        out.push_str(&format!("\nFrontmost App: {app_name}"));
    }
    if !browser_url.is_empty() {
        out.push_str(&format!("\nActive Browser URL: {browser_url}"));
    }
    if !last_focus.is_empty() {
        out.push_str(&format!(
            "\nUser's Latest Hover / Selected Area Focus: {last_focus}"
        ));
    }
    if !screen_text.is_empty() {
        out.push_str(&format!(
            "\nLive Screen Snapshot ({screen_source}):\n{}",
            trim_screen_text(screen_text, 1600)
        ));
    }
    out
}

/// Unified `tapy "<query>"` execution engine shared by BOTH Dock typing (`/api/ask`) and the Living Orb (`/api/talk`).
/// Runs the exact same 27-driver `run_turn()` loop with live screen + hover/area focus context attached.
fn run_dock_agent_turn(
    state: &ServerState,
    prompt: &str,
    auto_approve: bool,
    app_name: &str,
    app_bundle: Option<&str>,
    spoken_mode: bool,
) -> Result<(String, String, String), (&'static str, String)> {
    let backends = match LlmBackend::discover_chain_for_task(TaskIntent::Coding) {
        Ok(chain) if !chain.is_empty() => chain,
        _ => match get_or_refresh_backend(state) {
            Some(b) => vec![b],
            None => {
                return Err((
                    "503 Service Unavailable",
                    "No AI brain authorized. Run `tapy setup` in Terminal.".into(),
                ));
            }
        },
    };

    let mode = classify_app_mode(app_bundle, app_name);
    let active_root = detect_live_folder_for_app(mode, app_bundle, app_name, &state.root)
        .unwrap_or_else(|| state.root.clone());
    let mut ctx = sniff_all(&active_root, SniffOptions::default());
    if let (Some(bundle), true) = (app_bundle, !app_name.is_empty()) {
        ctx.targets.retain(|t| t.kind != TargetKind::App);
        ctx.targets.insert(
            0,
            Target {
                uri: format!("app://{bundle}"),
                kind: TargetKind::App,
                scope: crate::model::TargetScope::Global,
                name: format!("Active App: {app_name}"),
                summary: format!("Frontmost macOS desktop app ({bundle})"),
                source_sniffer: "dock",
                confidence: Confidence::High,
                hints: vec!["macos".into(), "frontmost".into()],
            },
        );
    }

    // Grab hot RAM screen context (< 8s old -> 0ms!) or fast text snapshot (Terminal/DOM/OCR)
    let now = now_ms();
    let cached = {
        let g = state.live_screen.lock().unwrap_or_else(|e| e.into_inner());
        if !g.text.is_empty() && now.saturating_sub(g.updated_ms) <= 8_000 {
            Some((g.source.clone(), g.text.clone(), g.url.clone()))
        } else {
            None
        }
    };
    let (screen_source, screen_text, browser_url) = match cached {
        Some((src, txt, url)) => (format!("{src} (cached)"), txt, url),
        None => {
            let details = detect_active_screen_details(mode, app_bundle, app_name);
            let (src, txt) = if spoken_mode {
                capture_fast_screen_text(mode, app_bundle, app_name)
            } else {
                ("sniff".into(), String::new())
            };
            if !txt.is_empty() {
                if let Ok(mut g) = state.live_screen.lock() {
                    g.text = txt.clone();
                    g.hash = sha256_hex(txt.as_bytes());
                    g.source = src.clone();
                    g.app = app_name.to_string();
                    g.url = details.browser_url.clone();
                    g.updated_ms = now_ms();
                }
            }
            (src, txt, details.browser_url)
        }
    };

    let last_focus = state
        .last_focus
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let live_persona = build_live_context_persona(
        app_name,
        &browser_url,
        &screen_source,
        &screen_text,
        &last_focus,
        spoken_mode,
    );

    let policy_file = load_policy(None);
    let policy = SafetyPolicy {
        auto_approve_mutate: auto_approve && !policy_file.block_mutate,
        allow_destructive: false,
        non_interactive: true,
    };
    let registry = DriverRegistry::default();

    // Clone history snapshot so mutex is NEVER held during blocking LLM/tool I/O.
    let base_history = {
        let g = state.history.lock().unwrap_or_else(|e| e.into_inner());
        g.clone()
    };

    let mut last_err = String::new();
    for backend in &backends {
        let mut local_history = base_history.clone();
        match run_turn(
            backend,
            &ctx,
            &registry,
            policy,
            &mut local_history,
            prompt,
            Some(&live_persona),
        ) {
            Ok(answer) => {
                trim_history(&mut local_history);
                if let Ok(mut g) = state.history.lock() {
                    *g = local_history;
                }
                return Ok((answer, backend.label.clone(), screen_source));
            }
            Err(err) => {
                last_err = format!("{}: {err}", backend.label);
            }
        }
    }
    Err(("500 Internal Server Error", last_err))
}

fn handle_api_tap(state: &ServerState) -> String {
    let entries = read_audit_entries();
    let total = entries.len();
    let blocked = entries.iter().filter(|e| e.decision == "blocked").count();
    let (verified, verify_note) = match verify_audit_chain() {
        Ok(n) => (true, format!("{n} SHA-256 entries intact")),
        Err((idx, reason)) => (false, format!("Tamper at entry #{idx}: {reason}")),
    };
    let policy = load_policy(None);
    let agents = scan_agent_tap_status();
    let mcps = scan_mcp_tap_status(&state.root);
    let snapshots = list_undo_snapshots();

    let recent_entries: Vec<JsonValue> = entries
        .into_iter()
        .rev()
        .take(40)
        .map(|e| {
            let mut m = BTreeMap::new();
            m.insert("id".into(), JsonValue::String(e.id));
            m.insert("ts_ms".into(), JsonValue::Number(e.ts_ms as f64));
            m.insert("source".into(), JsonValue::String(e.source));
            m.insert("target".into(), JsonValue::String(e.target));
            m.insert("action".into(), JsonValue::String(e.action));
            m.insert("tier".into(), JsonValue::String(e.tier));
            m.insert("decision".into(), JsonValue::String(e.decision));
            m.insert("payload".into(), JsonValue::String(e.payload));
            m.insert("reason".into(), JsonValue::String(e.reason));
            m.insert(
                "duration_ms".into(),
                JsonValue::Number(e.duration_ms as f64),
            );
            if let Some(u) = e.undo_id {
                m.insert("undo_id".into(), JsonValue::String(u));
            }
            JsonValue::Object(m)
        })
        .collect();

    let snap_arr: Vec<JsonValue> = snapshots
        .into_iter()
        .take(30)
        .map(|s| {
            let mut m = BTreeMap::new();
            m.insert("id".into(), JsonValue::String(s.id));
            m.insert("ts_ms".into(), JsonValue::Number(s.ts_ms as f64));
            m.insert("source".into(), JsonValue::String(s.source));
            m.insert("kind".into(), JsonValue::String(s.kind));
            m.insert("storage".into(), JsonValue::String(s.storage));
            m.insert("label".into(), JsonValue::String(s.label));
            m.insert("existed".into(), JsonValue::Bool(s.existed));
            m.insert("restored".into(), JsonValue::Bool(s.restored));
            if let Some(p) = s.path {
                m.insert("path".into(), JsonValue::String(p));
            }
            if let Some(k) = s.redis_key {
                m.insert("redis_key".into(), JsonValue::String(k));
            }
            JsonValue::Object(m)
        })
        .collect();

    let agent_arr: Vec<JsonValue> = agents
        .into_iter()
        .map(|a| {
            let mut m = BTreeMap::new();
            m.insert("name".into(), JsonValue::String(a.label.to_string()));
            m.insert("tapped".into(), JsonValue::Bool(a.tapped));
            JsonValue::Object(m)
        })
        .collect();

    let mcp_arr: Vec<JsonValue> = mcps
        .into_iter()
        .map(|s| {
            let mut m = BTreeMap::new();
            m.insert("name".into(), JsonValue::String(s.name));
            m.insert("tapped".into(), JsonValue::Bool(s.tapped));
            JsonValue::Object(m)
        })
        .collect();

    let mut out = BTreeMap::new();
    out.insert("ok".into(), JsonValue::Bool(true));
    out.insert("verified".into(), JsonValue::Bool(verified));
    out.insert("verify_note".into(), JsonValue::String(verify_note));
    out.insert("total_events".into(), JsonValue::Number(total as f64));
    out.insert("blocked_events".into(), JsonValue::Number(blocked as f64));
    out.insert("read_only".into(), JsonValue::Bool(policy.block_mutate));
    out.insert("agents".into(), JsonValue::Array(agent_arr));
    out.insert("mcps".into(), JsonValue::Array(mcp_arr));
    out.insert("entries".into(), JsonValue::Array(recent_entries));
    out.insert("snapshots".into(), JsonValue::Array(snap_arr));

    if let Ok(st) = crate::shadow::shadow_status_in(&crate::memory::tapy_home(), &state.root) {
        let mut sm = BTreeMap::new();
        sm.insert("active".into(), JsonValue::Bool(st.active));
        sm.insert("disabled".into(), JsonValue::Bool(st.disabled));
        sm.insert(
            "root".into(),
            JsonValue::String(st.root.display().to_string()),
        );
        sm.insert(
            "dirty_count".into(),
            JsonValue::Number(st.dirty_files.len() as f64),
        );
        let commits_arr: Vec<JsonValue> = st
            .commits
            .into_iter()
            .take(8)
            .map(|c| {
                let mut cm = BTreeMap::new();
                cm.insert("sha".into(), JsonValue::String(c.sha));
                cm.insert("short_sha".into(), JsonValue::String(c.short_sha));
                cm.insert("ts_secs".into(), JsonValue::Number(c.ts_secs as f64));
                cm.insert("message".into(), JsonValue::String(c.message));
                JsonValue::Object(cm)
            })
            .collect();
        sm.insert("commits".into(), JsonValue::Array(commits_arr));
        out.insert("shadow".into(), JsonValue::Object(sm));
    }

    JsonValue::Object(out).to_json_string()
}

fn handle_api_checkpoint(state: &ServerState, body: &str) -> (&'static str, String) {
    let msg = parse_json(body)
        .ok()
        .and_then(|j| j.get_str("message").map(String::from))
        .unwrap_or_else(|| "dock checkpoint".to_string());
    let root = match crate::shadow::resolve_explicit_shadow_root(&state.root) {
        Ok(r) => r,
        Err(err) => return ("400 Bad Request", json_err(&err)),
    };
    match crate::shadow::create_checkpoint_in(&crate::memory::tapy_home(), &root, &msg, "dock") {
        Ok(Some(c)) => {
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("short_sha".into(), JsonValue::String(c.short_sha));
            m.insert("message".into(), JsonValue::String(c.message));
            ("200 OK", JsonValue::Object(m).to_json_string())
        }
        Ok(None) => {
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert(
                "message".into(),
                JsonValue::String("No changes since last shadow checkpoint".into()),
            );
            ("200 OK", JsonValue::Object(m).to_json_string())
        }
        Err(err) => ("500 Internal Server Error", json_err(&err)),
    }
}

fn handle_api_undo(state: &ServerState, body: &str) -> (&'static str, String) {
    let parsed = parse_json(body).ok();
    if let Some(rev) = parsed
        .as_ref()
        .and_then(|j| j.get_str("shadow_rev"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let root = match crate::shadow::resolve_explicit_shadow_root(&state.root) {
            Ok(r) => r,
            Err(err) => return ("400 Bad Request", json_err(&err)),
        };
        return match crate::shadow::restore_shadow_in(
            &crate::memory::tapy_home(),
            &root,
            Some(rev),
            None,
            false,
        ) {
            Ok(msg) => {
                let mut m = BTreeMap::new();
                m.insert("ok".into(), JsonValue::Bool(true));
                m.insert("id".into(), JsonValue::String(rev.to_string()));
                m.insert("message".into(), JsonValue::String(msg));
                ("200 OK", JsonValue::Object(m).to_json_string())
            }
            Err(err) => ("500 Internal Server Error", json_err(&err)),
        };
    }

    let req_id = parsed
        .as_ref()
        .and_then(|j| j.get_str("id").map(String::from))
        .unwrap_or_default();
    let snaps = list_undo_snapshots();
    let chosen = if req_id.trim().is_empty() {
        snaps.iter().find(|s| !s.restored).or_else(|| snaps.first())
    } else {
        snaps.iter().find(|s| s.id == req_id.trim())
    };
    let Some(snap) = chosen else {
        return ("404 Not Found", json_err("No matching undo snapshot found"));
    };
    match apply_undo_snapshot(snap, false) {
        Ok(msg) => {
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("id".into(), JsonValue::String(snap.id.clone()));
            m.insert("message".into(), JsonValue::String(msg));
            ("200 OK", JsonValue::Object(m).to_json_string())
        }
        Err(err) => ("500 Internal Server Error", json_err(&err)),
    }
}

fn handle_api_policy_lock(body: &str) -> (&'static str, String) {
    let Ok(json) = parse_json(body) else {
        return ("400 Bad Request", json_err("Invalid JSON request body"));
    };
    let read_only = match json.get("read_only") {
        Some(JsonValue::Bool(b)) => *b,
        _ => {
            return (
                "400 Bad Request",
                json_err("Missing boolean field `read_only`"),
            )
        }
    };
    match set_policy_read_only(read_only) {
        Ok(state) => {
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("read_only".into(), JsonValue::Bool(state));
            ("200 OK", JsonValue::Object(m).to_json_string())
        }
        Err(err) => ("500 Internal Server Error", json_err(&err)),
    }
}

fn build_see_prompt(mode: &str, custom_prompt: &str) -> String {
    let custom = custom_prompt.trim();
    if !custom.is_empty() {
        return custom.to_string();
    }
    match mode {
        "suggest" => "Look carefully at my current screen and what I am working on. Give me the top 3 concrete, practical next steps, fixes, or recommendations right now — keep it brief and specific to what is visible.".to_string(),
        "fix" => "Inspect the error, warning, or bug visible on my screen right now. Explain the exact root cause and give me the copy-ready fix or command.".to_string(),
        _ => "Look at my current screen and explain clearly what I am looking at, summarizing key details, errors, or important context concisely.".to_string(),
    }
}

fn handle_api_see(state: &ServerState, body: &str) -> (&'static str, String) {
    let parsed = parse_json(body).unwrap_or(JsonValue::Null);
    let mode = parsed.get_str("mode").unwrap_or("explain").trim();
    let custom = parsed.get_str("prompt").unwrap_or("");
    let app_name = sanitize_display_name(parsed.get_str("active_app_name").unwrap_or(""));
    let app_bundle = parsed
        .get_str("active_app_bundle")
        .and_then(validate_bundle_id);

    let app_mode = classify_app_mode(app_bundle.as_deref(), &app_name);
    let active_root =
        detect_live_folder_for_app(app_mode, app_bundle.as_deref(), &app_name, &state.root)
            .unwrap_or_else(|| state.root.clone());
    let details = detect_active_screen_details(app_mode, app_bundle.as_deref(), &app_name);

    let mut extra = format!("Current working directory: {}", active_root.display());
    if !app_name.is_empty() {
        extra.push_str(&format!("\nFrontmost app: {app_name}"));
    }
    if !details.window_title.is_empty() {
        extra.push_str(&format!("\nActive window title: {}", details.window_title));
    }
    if !details.browser_url.is_empty() {
        extra.push_str(&format!("\nActive browser URL: {}", details.browser_url));
    }

    let recent_audit = read_audit_entries();
    if let Some(last) = recent_audit.last() {
        extra.push_str(&format!(
            "\nLatest tapy wiretap event: [{}] {} {} ({})",
            last.decision, last.source, last.action, last.target
        ));
    }

    let prompt = build_see_prompt(mode, custom);
    match analyze_screen(&active_root, &prompt, &extra) {
        Ok((answer, brain)) => {
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("answer".into(), JsonValue::String(answer));
            m.insert("brain".into(), JsonValue::String(brain));
            m.insert("mode".into(), JsonValue::String(mode.to_string()));
            ("200 OK", JsonValue::Object(m).to_json_string())
        }
        Err(err) => ("500 Internal Server Error", json_err(&err)),
    }
}

fn unwrap_spoken_reply(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    if s.starts_with("```") {
        let mut lines: Vec<&str> = s.lines().collect();
        if !lines.is_empty() && lines[0].trim().starts_with("```") {
            lines.remove(0);
        }
        if !lines.is_empty() && lines.last().is_some_and(|l| l.trim().starts_with("```")) {
            lines.pop();
        }
        s = lines.join("\n").trim().to_string();
    }
    if s.starts_with('{') && s.ends_with('}') {
        if let Ok(v) = parse_json(&s) {
            let mut extracted = None;
            for key in [
                "text",
                "answer",
                "reply",
                "message",
                "response",
                "summary",
                "explanation",
            ] {
                if let Some(t) = v.get_str(key) {
                    let cleaned = t.trim();
                    if !cleaned.is_empty() {
                        extracted = Some(cleaned.to_string());
                        break;
                    }
                }
            }
            if extracted.is_none() {
                if let JsonValue::Object(ref map) = v {
                    let mut parts: Vec<String> = Vec::new();
                    for priority in [
                        "error",
                        "cause",
                        "issue",
                        "problem",
                        "what",
                        "description",
                        "fix",
                        "solution",
                        "suggestion",
                        "tip",
                    ] {
                        if let Some(JsonValue::String(val)) = map.get(priority) {
                            let c = val.trim();
                            if !c.is_empty() && !parts.iter().any(|p| p == c) {
                                parts.push(c.to_string());
                            }
                        }
                    }
                    if parts.is_empty() {
                        for val in map.values() {
                            if let JsonValue::String(sv) = val {
                                let c = sv.trim();
                                if !c.is_empty() {
                                    parts.push(c.to_string());
                                }
                            }
                        }
                    }
                    if !parts.is_empty() {
                        extracted = Some(parts.join(" — "));
                    }
                }
            }
            if let Some(clean) = extracted {
                s = clean;
            }
        }
    }
    s.replace("**", "").replace('`', "").trim().to_string()
}

fn trim_screen_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(t);
        if out.len() >= max_chars {
            break;
        }
    }
    out.chars().take(max_chars).collect()
}

fn needs_full_image_vision(prompt: &str) -> bool {
    let low = prompt.to_ascii_lowercase();
    [
        "color",
        "colour",
        "design",
        "layout",
        "ui look",
        "looks like",
        "visual",
        "chart",
        "graph",
        "photo",
        "image",
        "screenshot",
        "icon",
        "logo",
    ]
    .iter()
    .any(|kw| low.contains(kw))
}

/// Captures visible screen text offline in ~15-120ms ($0 tokens):
/// Terminal tab text (~15ms) -> Browser DOM (~25ms) -> Apple Vision Neural Engine OCR (~100ms).
fn capture_fast_screen_text(
    mode: ActiveAppMode,
    bundle: Option<&str>,
    app_name: &str,
) -> (String, String) {
    #[cfg(target_os = "macos")]
    {
        if mode == ActiveAppMode::Terminal {
            let b = bundle.unwrap_or("").to_ascii_lowercase();
            if b == "com.apple.terminal" || app_name.eq_ignore_ascii_case("Terminal") {
                let sc = r#"tell application "Terminal" to if (count of windows) > 0 then return contents of selected tab of front window"#;
                if let Ok(out) = std::process::Command::new("osascript")
                    .args(["-e", sc])
                    .output()
                {
                    if out.status.success() {
                        let raw = String::from_utf8_lossy(&out.stdout);
                        let tail: Vec<&str> = raw
                            .lines()
                            .rev()
                            .filter(|l| !l.trim().is_empty())
                            .take(45)
                            .collect();
                        let joined: String = tail.into_iter().rev().collect::<Vec<_>>().join("\n");
                        let clean = trim_screen_text(&joined, 2200);
                        if !clean.is_empty() {
                            return ("terminal".to_string(), clean);
                        }
                    }
                }
            }
        }

        if mode == ActiveAppMode::Browser {
            let b = bundle.unwrap_or("").to_ascii_lowercase();
            let n = app_name.to_ascii_lowercase();
            let js_script = if b.contains("chrome") || n.contains("chrome") {
                Some(
                    r#"tell application "Google Chrome" to if (count of windows) > 0 then return execute active tab of front window javascript "document.body ? document.body.innerText.slice(0, 2200) : ''""#,
                )
            } else if b.contains("safari") || n == "safari" {
                Some(
                    r#"tell application "Safari" to if (count of windows) > 0 then return do JavaScript "document.body ? document.body.innerText.slice(0, 2200) : ''" in current tab of front window"#,
                )
            } else {
                None
            };
            if let Some(sc) = js_script {
                if let Ok(out) = std::process::Command::new("osascript")
                    .args(["-e", sc])
                    .output()
                {
                    if out.status.success() {
                        let clean = trim_screen_text(&String::from_utf8_lossy(&out.stdout), 2200);
                        if clean.len() >= 30 {
                            return ("browser-dom".to_string(), clean);
                        }
                    }
                }
            }
        }
    }

    match read_screen_ocr_fast(2200) {
        Ok(txt) if !txt.is_empty() => {
            ("apple-vision-ocr".to_string(), trim_screen_text(&txt, 2200))
        }
        _ => {
            let details = detect_active_screen_details(mode, bundle, app_name);
            let mut fallback = String::new();
            if !app_name.is_empty() {
                fallback.push_str(&format!("Active app: {app_name}\n"));
            }
            if !details.window_title.is_empty() {
                fallback.push_str(&format!("Window: {}\n", details.window_title));
            }
            if !details.browser_url.is_empty() {
                fallback.push_str(&format!("URL: {}", details.browser_url));
            }
            ("window-meta".to_string(), fallback.trim().to_string())
        }
    }
}

fn handle_api_live_tick(state: &ServerState, body: &str) -> (&'static str, String) {
    let t0 = Instant::now();
    let parsed = parse_json(body).unwrap_or(JsonValue::Null);
    let app_name = sanitize_display_name(parsed.get_str("active_app_name").unwrap_or(""));
    let app_bundle = parsed
        .get_str("active_app_bundle")
        .and_then(validate_bundle_id);
    let want_whisper = matches!(parsed.get("whisper"), Some(JsonValue::Bool(true)));

    let mode = classify_app_mode(app_bundle.as_deref(), &app_name);
    let details = detect_active_screen_details(mode, app_bundle.as_deref(), &app_name);
    let (source, text) = capture_fast_screen_text(mode, app_bundle.as_deref(), &app_name);
    let combined_key = format!("{}|{}|{}", app_name, details.browser_url, text);
    let hash = sha256_hex(combined_key.as_bytes());
    let ts = now_ms();

    let (changed, should_triage) = {
        let mut g = state.live_screen.lock().unwrap_or_else(|e| e.into_inner());
        let ch = g.hash != hash;
        let triage = want_whisper && ch && g.last_whisper_hash != hash && text.len() >= 40;
        g.text = text.clone();
        g.hash = hash.clone();
        g.source = source.clone();
        g.app = app_name.clone();
        g.url = details.browser_url.clone();
        g.updated_ms = ts;
        if triage {
            g.last_whisper_hash = hash;
        }
        (ch, triage)
    };

    let mut whisper: Option<String> = None;
    if should_triage {
        if let Ok(chain) = LlmBackend::discover_chain_for_task(TaskIntent::Quick) {
            let sys = "You are tapy's silent screen watcher. ONLY reply with 1 short spoken sentence (under 20 words, plain English, no markdown) if the screen text clearly shows a crash, compiler/runtime error, failed test, or urgent blocker. Otherwise reply with the exact single word: SILENT";
            let user_msg = format!(
                "App: {}\nWindow: {}\nURL: {}\nScreen text:\n{}",
                app_name, details.window_title, details.browser_url, text
            );
            let msgs = vec![ChatMessage::system(sys), ChatMessage::user(user_msg)];
            if let Ok((reply, _)) = complete_text_with_fallback(&chain, &msgs) {
                let clean = unwrap_spoken_reply(&reply);
                let trimmed = clean.trim();
                if !trimmed.is_empty()
                    && !trimmed.eq_ignore_ascii_case("silent")
                    && !trimmed.to_ascii_uppercase().starts_with("SILENT")
                {
                    whisper = Some(trimmed.to_string());
                }
            }
        }
    }

    let preview: String = text
        .lines()
        .take(2)
        .collect::<Vec<_>>()
        .join(" · ")
        .chars()
        .take(100)
        .collect();
    let mut m = BTreeMap::new();
    m.insert("ok".into(), JsonValue::Bool(true));
    m.insert("changed".into(), JsonValue::Bool(changed));
    m.insert("source".into(), JsonValue::String(source));
    m.insert(
        "elapsed_ms".into(),
        JsonValue::Number(t0.elapsed().as_secs_f64() * 1000.0),
    );
    m.insert("preview".into(), JsonValue::String(preview));
    if let Some(w) = whisper {
        m.insert("whisper".into(), JsonValue::String(w));
    }
    ("200 OK", JsonValue::Object(m).to_json_string())
}

/// Condenses a multi-line agent/tool response into a clean 1-2 sentence spoken summary for TTS.
fn summarize_for_speech(answer: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut in_code = false;
    for raw in answer.lines() {
        let t = raw.trim();
        if t.starts_with("```") {
            in_code = !in_code;
            continue;
        }
        if in_code || t.is_empty() {
            continue;
        }
        let cleaned = t
            .trim_start_matches(['#', '-', '*', '>', ' '])
            .replace("**", "")
            .replace('`', "");
        if !cleaned.is_empty() {
            lines.push(cleaned);
            if lines.len() >= 2 {
                break;
            }
        }
    }
    let joined = lines.join(" ");
    let clipped: String = joined.chars().take(210).collect();
    if clipped.is_empty() {
        "Done.".into()
    } else {
        clipped
    }
}

/// Living Orb voice/talk endpoint (`POST /api/talk`).
/// Directly executes tapy's unified 27-driver `run_turn()` engine with live screen + focus context.
fn handle_api_talk(state: &ServerState, body: &str) -> (&'static str, String) {
    let t0 = Instant::now();
    let Ok(parsed) = parse_json(body) else {
        return ("400 Bad Request", json_err("Invalid JSON request body"));
    };
    let prompt = parsed.get_str("prompt").unwrap_or("").trim();
    if prompt.is_empty() {
        return ("400 Bad Request", json_err("Prompt is empty"));
    }

    if is_stop_phrase(prompt) {
        let mut m = BTreeMap::new();
        m.insert("ok".into(), JsonValue::Bool(true));
        m.insert("stop".into(), JsonValue::Bool(true));
        m.insert(
            "answer".into(),
            JsonValue::String("Got it. Standing by.".into()),
        );
        m.insert(
            "spoken".into(),
            JsonValue::String("Got it. Standing by.".into()),
        );
        m.insert("elapsed_ms".into(), JsonValue::Number(0.0));
        return ("200 OK", JsonValue::Object(m).to_json_string());
    }

    let auto_approve = !matches!(parsed.get("auto_approve"), Some(JsonValue::Bool(false)));
    let app_name = sanitize_display_name(parsed.get_str("active_app_name").unwrap_or(""));
    let app_bundle = parsed
        .get_str("active_app_bundle")
        .and_then(validate_bundle_id);
    let force_vision = matches!(parsed.get("use_vision"), Some(JsonValue::Bool(true)));
    let mode = classify_app_mode(app_bundle.as_deref(), &app_name);

    // If explicitly visual (colors/layout/chart), run multimodal image vision in short spoken style.
    if force_vision || needs_full_image_vision(prompt) {
        let active_root =
            detect_live_folder_for_app(mode, app_bundle.as_deref(), &app_name, &state.root)
                .unwrap_or_else(|| state.root.clone());
        let spoken_prompt = format!(
            "Answer in 1 to 2 short spoken sentences (under 35 words, plain spoken English, no markdown or bullets): {prompt}"
        );
        return match analyze_screen(
            &active_root,
            &spoken_prompt,
            &format!("Frontmost app: {app_name}"),
        ) {
            Ok((answer, brain)) => {
                let mut m = BTreeMap::new();
                m.insert("ok".into(), JsonValue::Bool(true));
                m.insert("stop".into(), JsonValue::Bool(false));
                m.insert("answer".into(), JsonValue::String(answer.clone()));
                m.insert(
                    "spoken".into(),
                    JsonValue::String(summarize_for_speech(&answer)),
                );
                m.insert("brain".into(), JsonValue::String(brain));
                m.insert(
                    "screen_source".into(),
                    JsonValue::String("image-vision".into()),
                );
                m.insert(
                    "elapsed_ms".into(),
                    JsonValue::Number(t0.elapsed().as_secs_f64() * 1000.0),
                );
                ("200 OK", JsonValue::Object(m).to_json_string())
            }
            Err(err) => ("500 Internal Server Error", json_err(&err)),
        };
    }

    match run_dock_agent_turn(
        state,
        prompt,
        auto_approve,
        &app_name,
        app_bundle.as_deref(),
        true,
    ) {
        Ok((answer, brain, source)) => {
            let spoken = summarize_for_speech(&answer);
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("stop".into(), JsonValue::Bool(false));
            m.insert("answer".into(), JsonValue::String(answer));
            m.insert("spoken".into(), JsonValue::String(spoken));
            m.insert("brain".into(), JsonValue::String(brain));
            m.insert("screen_source".into(), JsonValue::String(source));
            m.insert(
                "elapsed_ms".into(),
                JsonValue::Number(t0.elapsed().as_secs_f64() * 1000.0),
            );
            ("200 OK", JsonValue::Object(m).to_json_string())
        }
        Err((status, err)) => (status, json_err(&err)),
    }
}

fn stop_active_speech(state: &ServerState) {
    let pid = {
        let mut g = state.speak_pid.lock().unwrap_or_else(|e| e.into_inner());
        g.take()
    };
    if let Some(p) = pid {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &p.to_string()])
            .status();
    }
    state.speaking.store(false, Ordering::SeqCst);
}

/// Fast, cached cursor hover explanation for the native macOS Hover Lens (`POST /api/hover`).
fn handle_api_hover(state: &ServerState, body: &str) -> (&'static str, String) {
    let t0 = Instant::now();
    let Ok(parsed) = parse_json(body) else {
        return ("400 Bad Request", json_err("Invalid JSON request body"));
    };
    let app = sanitize_display_name(parsed.get_str("app").unwrap_or(""));
    let role = sanitize_display_name(parsed.get_str("role").unwrap_or(""));
    let text = trim_screen_text(parsed.get_str("text").unwrap_or(""), 420);
    if text.is_empty() && role.is_empty() {
        return ("400 Bad Request", json_err("No hover context"));
    }

    let cache_key = sha256_hex(format!("{app}|{role}|{text}").as_bytes());
    if let Ok(g) = state.hover_cache.lock() {
        if let Some(hit) = g.get(&cache_key) {
            if let Ok(mut f) = state.last_focus.lock() {
                *f = format!(
                    "[{app}] {} -> {}",
                    text.chars().take(120).collect::<String>(),
                    hit
                );
            }
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("summary".into(), JsonValue::String(hit.clone()));
            m.insert("cached".into(), JsonValue::Bool(true));
            m.insert(
                "elapsed_ms".into(),
                JsonValue::Number(t0.elapsed().as_secs_f64() * 1000.0),
            );
            return ("200 OK", JsonValue::Object(m).to_json_string());
        }
    }

    let chain = match LlmBackend::discover_chain_for_task(TaskIntent::Quick) {
        Ok(c) if !c.is_empty() => c,
        _ => match get_or_refresh_backend(state) {
            Some(b) => vec![b],
            None => {
                let fallback = if !text.is_empty() {
                    text.chars().take(80).collect()
                } else {
                    format!("{app} {role}").trim().to_string()
                };
                let mut m = BTreeMap::new();
                m.insert("ok".into(), JsonValue::Bool(true));
                m.insert("summary".into(), JsonValue::String(fallback));
                m.insert("cached".into(), JsonValue::Bool(false));
                return ("200 OK", JsonValue::Object(m).to_json_string());
            }
        },
    };

    let sys = "You're tapy's tiny cursor tooltip. Explain what the user is pointing at in ONE short, natural human phrase (6 to 14 words max). Plain text only — no quotes, no markdown, no JSON, and never start with 'This is', 'The user', or 'Based on'. Be direct and helpful.";
    let user_msg = format!(
        "App: {}\nUI role: {}\nUnder cursor:\n{}",
        if app.is_empty() { "macOS" } else { &app },
        if role.is_empty() { "region" } else { &role },
        text
    );
    let msgs = vec![ChatMessage::system(sys), ChatMessage::user(user_msg)];

    match complete_text_with_fallback(&chain, &msgs) {
        Ok((raw, _)) => {
            let clean: String = unwrap_spoken_reply(&raw)
                .lines()
                .next()
                .unwrap_or("")
                .trim_matches(['"', '\'', ' '])
                .chars()
                .take(120)
                .collect();
            let summary = if clean.is_empty() {
                text.chars().take(80).collect()
            } else {
                clean
            };
            if let Ok(mut g) = state.hover_cache.lock() {
                if g.len() >= 128 {
                    g.clear();
                }
                g.insert(cache_key, summary.clone());
            }
            if let Ok(mut f) = state.last_focus.lock() {
                *f = format!(
                    "[{app}] {} -> {}",
                    text.chars().take(120).collect::<String>(),
                    summary
                );
            }
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("summary".into(), JsonValue::String(summary));
            m.insert("cached".into(), JsonValue::Bool(false));
            m.insert(
                "elapsed_ms".into(),
                JsonValue::Number(t0.elapsed().as_secs_f64() * 1000.0),
            );
            ("200 OK", JsonValue::Object(m).to_json_string())
        }
        Err(err) => ("500 Internal Server Error", json_err(&err)),
    }
}

/// Only accepts temporary region captures written under `/tmp/tapy-region-*` (no `..` traversal).
fn validate_region_image_path(raw_img: &str) -> Option<PathBuf> {
    let trimmed = raw_img.trim();
    if trimmed.starts_with("/tmp/tapy-region-")
        && !trimmed.contains("..")
        && !trimmed.contains('\0')
        && PathBuf::from(trimmed).is_file()
    {
        Some(PathBuf::from(trimmed))
    } else {
        None
    }
}

/// Explains a user drag-selected screen region (`POST /api/region`).
/// Fast OCR text path (~1s) for code/errors/text, automatic cropped Vision LLM fallback for charts/UI/images.
fn handle_api_region(state: &ServerState, body: &str) -> (&'static str, String) {
    let t0 = Instant::now();
    let Ok(parsed) = parse_json(body) else {
        return ("400 Bad Request", json_err("Invalid JSON request body"));
    };
    let app = sanitize_display_name(parsed.get_str("app").unwrap_or(""));
    let ocr_text = trim_screen_text(parsed.get_str("text").unwrap_or(""), 2000);
    let custom_prompt = parsed.get_str("prompt").unwrap_or("").trim();
    let raw_img = parsed.get_str("image_path").unwrap_or("");
    let valid_img_path = validate_region_image_path(raw_img);

    if ocr_text.is_empty() && valid_img_path.is_none() {
        return ("400 Bad Request", json_err("Empty region selection"));
    }

    let cleanup_img = |p: &Option<PathBuf>| {
        if let Some(ref path) = p {
            let _ = std::fs::remove_file(path);
        }
    };

    // Route to fast text brain when region clearly contains readable text (unless explicitly visual).
    let use_text_path = ocr_text.len() >= 12 && !needs_full_image_vision(custom_prompt);
    let result: Result<(String, String, &'static str), String> = if use_text_path {
        let chain = match LlmBackend::discover_chain_for_task(TaskIntent::Quick) {
            Ok(c) if !c.is_empty() => c,
            _ => match get_or_refresh_backend(state) {
                Some(b) => vec![b],
                None => {
                    cleanup_img(&valid_img_path);
                    return (
                        "503 Service Unavailable",
                        json_err("No AI brain authorized. Run `tapy setup` in Terminal."),
                    );
                }
            },
        };
        let sys = "You're tapy, a sharp, warm human teammate. The user just dragged a selection box on their screen. Explain what's in their selection in 1 to 2 short, natural conversational sentences (max 38 words). Plain English only — no markdown, no bullets, no JSON, never say 'Based on the selection' or 'This text shows'. If it's an error, say what caused it and how to fix it.";
        let user_msg = if custom_prompt.is_empty() {
            format!(
                "App: {}\nSelected area text:\n{}",
                if app.is_empty() { "macOS" } else { &app },
                ocr_text
            )
        } else {
            format!(
                "App: {}\nQuestion: {}\nSelected area text:\n{}",
                if app.is_empty() { "macOS" } else { &app },
                custom_prompt,
                ocr_text
            )
        };
        let msgs = vec![ChatMessage::system(sys), ChatMessage::user(user_msg)];
        complete_text_with_fallback(&chain, &msgs)
            .map(|(ans, b)| (unwrap_spoken_reply(&ans), b.label.clone(), "region-ocr"))
    } else if let Some(ref img_path) = valid_img_path {
        let prompt = if custom_prompt.is_empty() {
            "Explain what is inside this selected screen region in 1 to 2 short, natural human sentences (under 38 words, plain English, no markdown)."
        } else {
            custom_prompt
        };
        let extra = format!(
            "App: {}\nOCR hint: {}",
            if app.is_empty() { "macOS" } else { &app },
            if ocr_text.is_empty() {
                "(visual region)"
            } else {
                &ocr_text
            }
        );
        analyze_image_file(img_path, prompt, &extra)
            .map(|(ans, b)| (unwrap_spoken_reply(&ans), b, "region-vision"))
    } else {
        Err("No readable text or image in selection".to_string())
    };

    cleanup_img(&valid_img_path);

    match result {
        Ok((answer, brain, source)) => {
            if let Ok(mut f) = state.last_focus.lock() {
                let snippet: String = ocr_text.chars().take(120).collect();
                *f = format!(
                    "[Selected in {}] {} -> {}",
                    if app.is_empty() { "macOS" } else { &app },
                    if snippet.is_empty() {
                        "visual area"
                    } else {
                        &snippet
                    },
                    answer
                );
            }
            if let Ok(mut g) = state.history.lock() {
                let preview: String = ocr_text.chars().take(120).collect();
                let u_note = if preview.is_empty() {
                    format!(
                        "[Selected visual area in {}]",
                        if app.is_empty() { "macOS" } else { &app }
                    )
                } else {
                    format!("[Selected area]: {preview}")
                };
                g.push(ChatMessage::user(u_note));
                g.push(ChatMessage::assistant(&answer));
                trim_history(&mut g);
            }
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("answer".into(), JsonValue::String(answer));
            m.insert("brain".into(), JsonValue::String(brain));
            m.insert("source".into(), JsonValue::String(source.into()));
            m.insert(
                "elapsed_ms".into(),
                JsonValue::Number(t0.elapsed().as_secs_f64() * 1000.0),
            );
            ("200 OK", JsonValue::Object(m).to_json_string())
        }
        Err(err) => ("500 Internal Server Error", json_err(&err)),
    }
}

fn trim_history(history: &mut Vec<ChatMessage>) {
    if history.len() <= MAX_HISTORY_MESSAGES {
        return;
    }
    let system = history.first().cloned();
    let keep = MAX_HISTORY_MESSAGES - 1;
    let tail = history.split_off(history.len().saturating_sub(keep));
    history.clear();
    if let Some(sys) = system {
        if sys.role == "system" {
            history.push(sys);
        }
    }
    history.extend(tail);
}

fn handle_api_listen(state: &ServerState) -> (&'static str, String) {
    if state
        .listening
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return ("409 Conflict", json_err("Already listening on microphone"));
    }
    let _guard = FlagGuard(&state.listening);

    let ears = match ensure_ears_binary() {
        Ok(p) => p,
        Err(e) => return ("500 Internal Server Error", json_err(&e)),
    };
    let out = match std::process::Command::new(&ears)
        .args(["--silence", "1.6", "--max", "15.0"])
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            return (
                "500 Internal Server Error",
                json_err(&format!("failed launching speech helper: {e}")),
            )
        }
    };

    match out.status.code() {
        Some(0) => {
            let transcript = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("transcript".into(), JsonValue::String(transcript));
            ("200 OK", JsonValue::Object(m).to_json_string())
        }
        Some(2) => {
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("transcript".into(), JsonValue::String(String::new()));
            ("200 OK", JsonValue::Object(m).to_json_string())
        }
        Some(code) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let msg = if err.is_empty() {
                format!("Speech recognition failed (exit {code})")
            } else {
                err
            };
            ("500 Internal Server Error", json_err(&msg))
        }
        None => (
            "500 Internal Server Error",
            json_err("Speech recognition terminated by signal"),
        ),
    }
}

fn handle_api_speak(state: &Arc<ServerState>, body: &str) -> (&'static str, String) {
    let Ok(json) = parse_json(body) else {
        return ("400 Bad Request", json_err("Invalid JSON request body"));
    };
    let text = json.get_str("text").unwrap_or("").trim().to_string();
    if text.is_empty() {
        return ("400 Bad Request", json_err("Text is empty"));
    }
    let sync = matches!(json.get("sync"), Some(JsonValue::Bool(true)));

    // Interrupt any previous speech cleanly (barge-in friendly).
    stop_active_speech(state);
    state.speaking.store(true, Ordering::SeqCst);

    let child = match spawn_speak_process(&text, None, Some(196)) {
        Ok(Some(c)) => c,
        Ok(None) => {
            state.speaking.store(false, Ordering::SeqCst);
            return ("200 OK", r#"{"ok":true}"#.to_string());
        }
        Err(err) => {
            state.speaking.store(false, Ordering::SeqCst);
            return ("500 Internal Server Error", json_err(&err));
        }
    };

    let pid = child.id();
    if let Ok(mut g) = state.speak_pid.lock() {
        *g = Some(pid);
    }

    if sync {
        let mut child = child;
        let _ = child.wait();
        if let Ok(mut g) = state.speak_pid.lock() {
            if *g == Some(pid) {
                *g = None;
            }
        }
        state.speaking.store(false, Ordering::SeqCst);
        return ("200 OK", r#"{"ok":true}"#.to_string());
    }

    let st = Arc::clone(state);
    thread::spawn(move || {
        let mut child = child;
        let _ = child.wait();
        if let Ok(mut g) = st.speak_pid.lock() {
            if *g == Some(pid) {
                *g = None;
            }
        }
        st.speaking.store(false, Ordering::SeqCst);
    });
    ("200 OK", r#"{"ok":true}"#.to_string())
}

fn json_err(msg: &str) -> String {
    let mut m = BTreeMap::new();
    m.insert("ok".into(), JsonValue::Bool(false));
    m.insert("error".into(), JsonValue::String(msg.to_string()));
    JsonValue::Object(m).to_json_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_bundle_ids_origins_and_constant_time_tokens() {
        assert_eq!(
            validate_bundle_id("com.google.Chrome").as_deref(),
            Some("com.google.Chrome")
        );
        assert!(validate_bundle_id("Beta").is_none());
        assert!(validate_bundle_id("com.evil; rm -rf /").is_none());

        assert!(is_allowed_origin("http://127.0.0.1:4242", 4242));
        assert!(is_allowed_origin("http://localhost:4242", 4242));
        assert!(!is_allowed_origin("https://evil.example", 4242));

        assert!(constant_time_eq("abc123", "abc123"));
        assert!(!constant_time_eq("abc123", "abc124"));
        assert!(!constant_time_eq("abc", "abcd"));

        let tok = generate_session_token();
        assert_eq!(tok.len(), 32);
    }

    #[test]
    fn trims_history_preserving_system_message() {
        let mut h = vec![ChatMessage::system("sys")];
        for i in 0..40 {
            h.push(ChatMessage::user(format!("u{i}")));
        }
        trim_history(&mut h);
        assert_eq!(h.len(), MAX_HISTORY_MESSAGES);
        assert_eq!(h[0].role, "system");
        assert_eq!(h.last().unwrap().content, "u39");
    }

    #[test]
    fn classifies_active_app_modes_and_parses_query_params() {
        assert_eq!(
            classify_app_mode(Some("com.google.Chrome"), "Google Chrome"),
            ActiveAppMode::Browser
        );
        assert_eq!(
            classify_app_mode(Some("com.apple.Terminal"), "Terminal"),
            ActiveAppMode::Terminal
        );
        assert_eq!(
            classify_app_mode(Some("com.mitchellh.ghostty"), "Ghostty"),
            ActiveAppMode::Terminal
        );
        assert_eq!(
            classify_app_mode(Some("com.microsoft.VSCode"), "Code"),
            ActiveAppMode::Ide
        );
        assert_eq!(
            classify_app_mode(Some("com.jetbrains.intellij"), "IntelliJ IDEA"),
            ActiveAppMode::Ide
        );
        assert_eq!(
            classify_app_mode(Some("com.apple.finder"), "Finder"),
            ActiveAppMode::Finder
        );
        assert_eq!(
            classify_app_mode(Some("com.apple.iCal"), "Calendar"),
            ActiveAppMode::AppleCalendar
        );
        assert_eq!(
            classify_app_mode(Some("com.tinyspeck.slackmacgap"), "Slack"),
            ActiveAppMode::OtherApp
        );
        assert_eq!(
            parse_query_param(
                "/api/context?bundle=com.google.Chrome&app=Google+Chrome",
                "app"
            )
            .as_deref(),
            Some("Google Chrome")
        );
    }

    #[test]
    fn builds_context_aware_suggestions_and_see_prompts() {
        let pr_screen = ScreenContextDetails {
            window_title: "Fix wiretap parser #42".into(),
            browser_url: "https://github.com/UmairBaig8/tapy/pull/42".into(),
        };
        let s = build_context_suggestions(
            ActiveAppMode::Browser,
            "Google Chrome",
            &pr_screen,
            "Browser",
            false,
        );
        assert!(s[0].get_str("title").unwrap_or("").contains("GitHub PR"));

        let local_screen = ScreenContextDetails {
            window_title: "tapy local".into(),
            browser_url: "http://localhost:3000/dashboard".into(),
        };
        let s2 = build_context_suggestions(
            ActiveAppMode::Browser,
            "Google Chrome",
            &local_screen,
            "Browser",
            false,
        );
        assert!(s2[0].get_str("title").unwrap_or("").contains("local UI"));

        let ide_s = build_context_suggestions(
            ActiveAppMode::Ide,
            "Cursor",
            &ScreenContextDetails::default(),
            "tapy",
            true,
        );
        assert!(ide_s.iter().any(|x| x
            .get_str("title")
            .unwrap_or("")
            .contains("uncommitted diff")));

        assert!(build_see_prompt("suggest", "").contains("top 3"));
        assert!(build_see_prompt("fix", "").contains("root cause"));
        assert_eq!(
            build_see_prompt("explain", "check port 3000"),
            "check port 3000"
        );
    }

    #[test]
    fn toggles_policy_read_only_in_temp_file() {
        let tmp =
            std::env::temp_dir().join(format!("tapy-pol-test-{}.toml", crate::audit::now_ms()));
        assert_eq!(
            crate::tap::set_policy_read_only_in(&tmp, true).unwrap(),
            true
        );
        let p1 = crate::tap::load_policy(Some(&tmp));
        assert!(p1.block_mutate);
        assert_eq!(
            crate::tap::set_policy_read_only_in(&tmp, false).unwrap(),
            false
        );
        let p2 = crate::tap::load_policy(Some(&tmp));
        assert!(!p2.block_mutate);
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn detects_visual_only_queries_and_stop_phrases() {
        assert!(needs_full_image_vision("how does the UI look right now?"));
        assert!(needs_full_image_vision(
            "check the color contrast on this logo"
        ));
        assert!(!needs_full_image_vision("why did cargo test fail?"));
        assert!(!needs_full_image_vision("explain this stack trace"));
        assert!(is_stop_phrase("thanks tapy."));
        assert!(is_stop_phrase("Stop"));
        assert!(!is_stop_phrase("can you check my git status"));
        assert_eq!(trim_screen_text("  a \n\n  b  \n", 10), "a\nb");
        assert_eq!(
            unwrap_spoken_reply("```json\n{\"text\": \"Looks like a build error.\"}\n```"),
            "Looks like a build error."
        );
        assert_eq!(
            unwrap_spoken_reply(
                "{\"error\": \"borrow of moved value\", \"fix\": \"clone or borrow cfg\"}"
            ),
            "borrow of moved value — clone or borrow cfg"
        );
    }

    #[test]
    fn validates_region_image_path_strictly() {
        assert!(validate_region_image_path("/etc/passwd").is_none());
        assert!(validate_region_image_path("/tmp/tapy-region-../etc/passwd").is_none());
        assert!(validate_region_image_path("/tmp/other.jpg").is_none());
        let ok_path = format!("/tmp/tapy-region-test-{}.jpg", crate::audit::now_ms());
        std::fs::write(&ok_path, b"jpg").unwrap();
        assert_eq!(
            validate_region_image_path(&ok_path),
            Some(PathBuf::from(&ok_path))
        );
        let _ = std::fs::remove_file(&ok_path);
    }

    #[test]
    fn builds_live_context_persona_and_spoken_summary() {
        let persona = build_live_context_persona(
            "Google Chrome",
            "https://youtube.com/watch?v=123",
            "browser-dom (cached)",
            "Hotel Transylvania clip",
            "[Google Chrome] pause button -> pauses video",
            true,
        );
        assert!(persona.contains("LIVE VOICE ASSISTANT MODE"));
        assert!(persona.contains("Google Chrome"));
        assert!(persona.contains("switch_tab"));
        assert!(persona.contains("media"));
        assert!(persona.contains("Hotel Transylvania"));
        assert!(persona.contains("pauses video"));

        assert_eq!(
            summarize_for_speech("## Status\n- **All good**\n```bash\necho hi\n```"),
            "Status All good"
        );
    }
}

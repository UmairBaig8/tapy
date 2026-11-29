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
use crate::drivers::{DriverRegistry, SafetyPolicy};
use crate::json::{parse_json, JsonValue};
use crate::llm::{ChatMessage, LlmBackend};
use crate::memory::load_config;
use crate::model::{Confidence, Target, TargetKind};
use crate::sniffers::{sniff_all, SniffOptions};
use crate::voice::{ensure_ears_binary, speak_text};

const OVERLAY_HTML_TEMPLATE: &str = include_str!("overlay.html");
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_CONCURRENT_CONNS: usize = 16;
const MAX_HISTORY_MESSAGES: usize = 24;
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);

struct ServerState {
    root: PathBuf,
    port: u16,
    token: String,
    html: String,
    backend: Mutex<Option<LlmBackend>>,
    history: Mutex<Vec<ChatMessage>>,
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
                        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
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

fn validate_api_request(req: &HttpRequest, state: &ServerState) -> Result<(), (&'static str, String)> {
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
            Ok(()) => ("200 OK", "application/json", handle_api_context(state)),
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

fn handle_api_context(state: &ServerState) -> String {
    let ctx = sniff_all(&state.root, SniffOptions::default());
    let brain_label = get_or_refresh_backend(state)
        .map(|b| b.id)
        .unwrap_or_else(|| "none".to_string());

    let mut obj = BTreeMap::new();
    obj.insert("brain".into(), JsonValue::String(brain_label));
    obj.insert("scope".into(), JsonValue::String(ctx.scope.label().into()));
    obj.insert("root".into(), JsonValue::String(ctx.root.clone()));
    obj.insert(
        "elapsed_ms".into(),
        JsonValue::Number(ctx.total_elapsed.as_secs_f64() * 1000.0),
    );
    obj.insert(
        "stack".into(),
        JsonValue::Array(ctx.stack.into_iter().map(JsonValue::String).collect()),
    );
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

    let Some(backend) = get_or_refresh_backend(state) else {
        return (
            "503 Service Unavailable",
            json_err("No AI brain authorized. Run `tapy setup` in Terminal."),
        );
    };

    let mut ctx = sniff_all(&state.root, SniffOptions::default());
    if let (Some(bundle), true) = (app_bundle, !app_name.is_empty()) {
        ctx.targets.retain(|t| t.kind != TargetKind::App);
        ctx.targets.insert(
            0,
            Target {
                uri: format!("app://{bundle}"),
                kind: TargetKind::App,
                name: format!("Active App: {app_name}"),
                summary: format!("Frontmost macOS desktop app ({bundle})"),
                source_sniffer: "dock",
                confidence: Confidence::High,
                hints: vec!["macos".into(), "frontmost".into()],
            },
        );
    }

    let policy = SafetyPolicy {
        auto_approve_mutate: auto_approve,
        allow_destructive: false,
        non_interactive: true,
    };
    let registry = DriverRegistry::default();

    // Clone history snapshot so mutex is NEVER held during blocking LLM/tool I/O.
    let mut local_history = {
        let g = state.history.lock().unwrap_or_else(|e| e.into_inner());
        g.clone()
    };

    match run_turn(
        &backend,
        &ctx,
        &registry,
        policy,
        &mut local_history,
        prompt,
        None,
    ) {
        Ok(answer) => {
            trim_history(&mut local_history);
            if let Ok(mut g) = state.history.lock() {
                *g = local_history;
            }
            let mut m = BTreeMap::new();
            m.insert("ok".into(), JsonValue::Bool(true));
            m.insert("answer".into(), JsonValue::String(answer));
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
        return (
            "409 Conflict",
            json_err("Already listening on microphone"),
        );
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

    if state
        .speaking
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return ("409 Conflict", json_err("Already speaking"));
    }

    let st = Arc::clone(state);
    thread::spawn(move || {
        let _guard = FlagGuard(&st.speaking);
        let _ = speak_text(&text, None);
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
}

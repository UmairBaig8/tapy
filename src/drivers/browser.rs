use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::audit::{base64_decode, redact_secrets};
use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};
use crate::json::{escape_json_str, parse_json, JsonValue};

const MAX_WS_FRAME_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB cap (supports full-page Retina PNG screenshots)

/// Zero-dependency live Chrome DevTools Protocol (CDP) Browser driver (`cdp://...` & `browser://...`).
/// Includes a built-in RFC 6455 WebSocket client over `TcpStream` supporting DOM reads, navigation,
/// clicks, form fills, key presses, element waits, console/exception capture, network monitoring,
/// and background `Page.captureScreenshot` PNG capture — zero Playwright, zero Node.
pub struct BrowserDriver;

#[derive(Debug, Clone)]
pub struct CdpTab {
    pub id: String,
    pub title: String,
    pub url: String,
    pub ws_url: String,
}

#[derive(Debug, Clone)]
pub struct NetPending {
    pub method: String,
    pub url: String,
    pub started_at: Instant,
}

#[derive(Debug, Clone)]
pub struct NetworkEventSummary {
    pub is_error: bool,
    pub line: String,
}

impl TargetDriver for BrowserDriver {
    fn name(&self) -> &'static str {
        "browser"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("web://") || uri.starts_with("browser://") || uri.starts_with("cdp://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let host_port = extract_host_port(uri);
        let tabs = list_cdp_tabs(&host_port)?;

        let mut details = format!("CDP endpoint: http://{host_port}\nOpen tabs ({}):\n", tabs.len());
        for (i, t) in tabs.iter().enumerate().take(15) {
            details.push_str(&format!("  [{i}] {} — {}\n", t.title, t.url));
        }

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary: format!("Live Chrome/CDP browser at {host_port} ({} page tab(s))", tabs.len()),
            capabilities: vec![
                "tabs (read) — list open browser tabs".into(),
                "read_dom [tab_idx] (read) — extract page text, title, interactive elements & WebMCP tools".into(),
                "console [secs] [tab=N] (read) — capture console logs, warnings & uncaught JS exceptions".into(),
                "network [secs] [errors|all] [tab=N] (read) — capture HTTP/XHR/fetch requests, status codes & failures".into(),
                "wait_for [!]<css_selector> [timeout_secs] [tab=N] (read) — wait until element appears (or disappears with `!selector`)".into(),
                "launch [url] [headless] (mutate) — launch isolated Chrome/Chromium with CDP enabled (visible or headless)".into(),
                "screenshot [path] [full] [tab=N] (mutate) — capture tab PNG via CDP (works even when unfocused/headless)".into(),
                "navigate <url> (mutate) — navigate active tab to URL (auto-launches isolated Chrome if CDP isn't running)".into(),
                "click <css_selector_or_text> (mutate) — click button/link on active page".into(),
                "fill <css_selector> = <value> (mutate) — fill an input field on active page".into(),
                "press <key> (mutate) — dispatch real keyboard key event (Enter, Escape, Tab, ArrowDown, etc.)".into(),
                "eval <js_expression> (mutate) — evaluate JS on active page".into(),
                "close_tab [tab_idx] (destructive) — close a browser tab".into(),
            ],
            details: truncate(&details, 2800),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        match req.action.trim().to_ascii_lowercase().as_str() {
            "tabs" | "list" | "read_dom" | "dom" | "text" | "console" | "logs" | "errors"
            | "network" | "net" | "requests" | "wait_for" | "wait" => SafetyTier::Read,
            "navigate" | "goto" | "launch" | "open" | "click" | "fill" | "eval" | "press"
            | "key" | "screenshot" | "shot" => SafetyTier::Mutate,
            "close_tab" | "close" => SafetyTier::Destructive,
            _ => SafetyTier::Mutate,
        }
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let host_port = extract_host_port(&req.uri);
        let action = req.action.trim().to_ascii_lowercase();
        let tier = self.classify_safety(req);

        // `launch` / `open` starts an isolated CDP-enabled Chromium/Chrome instance if not already running.
        if action == "launch" || action == "open" {
            let (url, headless) = parse_launch_payload(&req.payload);
            let out = launch_cdp_browser(&host_port, &url, headless)?;
            return Ok(ActionResult {
                ok: true,
                tier,
                output: truncate(&out, 4000),
            });
        }

        // `navigate` / `goto` auto-launches an isolated local Chrome with CDP if port isn't open yet.
        if action == "navigate" || action == "goto" {
            let url = req.payload.trim();
            if url.is_empty() {
                return Err("navigate requires a URL in payload".to_string());
            }
            if list_cdp_tabs(&host_port).is_err() && extract_local_cdp_port(&host_port).is_some() {
                let out = launch_cdp_browser(&host_port, url, false)?;
                return Ok(ActionResult {
                    ok: true,
                    tier,
                    output: truncate(&out, 4000),
                });
            }
        }

        let tabs = list_cdp_tabs(&host_port)?;

        if action == "tabs" || action == "list" {
            let mut out = String::new();
            for (i, t) in tabs.iter().enumerate() {
                out.push_str(&format!("[{i}] {} — {}\n", t.title, t.url));
            }
            return Ok(ActionResult {
                ok: true,
                tier,
                output: if out.is_empty() {
                    "(no page tabs open)".into()
                } else {
                    out
                },
            });
        }

        let pick_tab = |idx: usize| -> Result<&CdpTab, String> {
            tabs.get(idx)
                .ok_or_else(|| format!("Tab index {idx} not found ({} open tabs)", tabs.len()))
        };

        let output = match action.as_str() {
            "read_dom" | "dom" | "text" => {
                let idx = req.payload.trim().parse::<usize>().unwrap_or(0);
                let tab = pick_tab(idx)?;
                let js = r#"(() => {
                  const items = [];
                  document.querySelectorAll('a,button,input,textarea,select,[role="button"]').forEach((el, i) => {
                    if (items.length >= 30) return;
                    const label = (el.innerText || el.value || el.placeholder || el.getAttribute('aria-label') || el.name || '').trim().slice(0, 60);
                    const id = el.id ? '#' + el.id : '';
                    const tag = el.tagName.toLowerCase();
                    if (label || id) items.push(`${tag}${id}: ${label}`);
                  });
                  const webmcp = [];
                  document.querySelectorAll('[toolname]').forEach((el) => {
                    if (webmcp.length >= 20) return;
                    webmcp.push({
                      name: el.getAttribute('toolname'),
                      description: (el.getAttribute('tooldescription') || '').slice(0, 160),
                      tag: el.tagName.toLowerCase()
                    });
                  });
                  const hasModelContext = (typeof navigator !== 'undefined' && 'modelContext' in navigator) || ('modelContext' in document);
                  const out = {
                    title: document.title,
                    url: location.href,
                    interactive: items,
                    text: (document.body ? document.body.innerText : '').slice(0, 1800)
                  };
                  if (webmcp.length > 0 || hasModelContext) {
                    out.webmcp = { api_present: hasModelContext, declarative_tools: webmcp };
                  }
                  return JSON.stringify(out);
                })()"#;
                cdp_eval(&tab.ws_url, js)?
            }
            "console" | "logs" | "errors" => {
                let (secs, tab_idx, errors_only) =
                    parse_console_payload(&req.payload, action == "errors");
                let tab = pick_tab(tab_idx)?;
                capture_cdp_console(&tab.ws_url, Duration::from_secs(secs), errors_only)?
            }
            "network" | "net" | "requests" => {
                let (secs, errors_only, tab_idx) = parse_network_payload(&req.payload);
                let tab = pick_tab(tab_idx)?;
                capture_cdp_network(&tab.ws_url, Duration::from_secs(secs), errors_only)?
            }
            "screenshot" | "shot" => {
                let (out_path, full_page, tab_idx) = parse_screenshot_payload(&req.payload);
                let tab = pick_tab(tab_idx)?;
                capture_cdp_screenshot(&tab.ws_url, Path::new(&out_path), full_page)?
            }
            "wait_for" | "wait" => {
                let (selector, timeout_secs, tab_idx) = parse_wait_for_payload(&req.payload)?;
                let tab = pick_tab(tab_idx)?;
                cdp_wait_for(&tab.ws_url, &selector, Duration::from_secs(timeout_secs))?
            }
            "press" | "key" => {
                let key = req.payload.trim();
                if key.is_empty() {
                    return Err(
                        "press requires a key name (e.g. Enter, Escape, Tab, ArrowDown, Space, or 'a')"
                            .to_string(),
                    );
                }
                let tab = pick_tab(0)?;
                cdp_press_key(&tab.ws_url, key)?
            }
            "navigate" | "goto" => {
                let url = req.payload.trim();
                if url.is_empty() {
                    return Err("navigate requires a URL in payload".to_string());
                }
                let tab = pick_tab(0)?;
                let mut params = BTreeMap::new();
                params.insert("url".into(), JsonValue::String(url.to_string()));
                cdp_command(&tab.ws_url, "Page.navigate", JsonValue::Object(params))?;
                format!("Navigated tab '{}' to {url}", tab.title)
            }
            "click" => {
                let sel = req.payload.trim();
                if sel.is_empty() {
                    return Err("click requires a CSS selector or visible button text".to_string());
                }
                let tab = pick_tab(0)?;
                let escaped = escape_json_str(sel);
                let js = format!(
                    r#"(() => {{
                      const q = "{escaped}";
                      let el = null;
                      try {{ el = document.querySelector(q); }} catch(_) {{}}
                      if (!el) {{
                        const all = Array.from(document.querySelectorAll('button,a,[role="button"],input[type="submit"]'));
                        el = all.find(e => (e.innerText || e.value || '').trim().toLowerCase().includes(q.toLowerCase()));
                      }}
                      if (!el) return "NOT_FOUND: " + q;
                      el.click();
                      return "CLICKED: " + (el.innerText || el.tagName).trim().slice(0, 80);
                    }})()"#
                );
                cdp_eval(&tab.ws_url, &js)?
            }
            "fill" => {
                let (sel, val) = parse_fill_payload(&req.payload)?;
                let tab = pick_tab(0)?;
                let esc_sel = escape_json_str(&sel);
                let esc_val = escape_json_str(&val);
                let js = format!(
                    r#"(() => {{
                      const el = document.querySelector("{esc_sel}");
                      if (!el) return "NOT_FOUND: {esc_sel}";
                      el.focus();
                      el.value = "{esc_val}";
                      el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                      el.dispatchEvent(new Event('change', {{ bubbles: true }}));
                      return "FILLED: {esc_sel}";
                    }})()"#
                );
                cdp_eval(&tab.ws_url, &js)?
            }
            "eval" => {
                let expr = req.payload.trim();
                if expr.is_empty() {
                    return Err("eval requires a JavaScript expression in payload".to_string());
                }
                let tab = pick_tab(0)?;
                cdp_eval(&tab.ws_url, expr)?
            }
            "close_tab" | "close" => {
                let idx = req.payload.trim().parse::<usize>().unwrap_or(0);
                let tab = pick_tab(idx)?;
                let url = format!("http://{host_port}/json/close/{}", tab.id);
                let out = Command::new("curl")
                    .args(["-sS", "--max-time", "3", &url])
                    .output()
                    .map_err(|e| format!("curl failed: {e}"))?;
                String::from_utf8_lossy(&out.stdout).trim().to_string()
            }
            other => {
                return Err(format!(
                    "Unsupported browser action '{other}' (supported: tabs, read_dom, console, network, wait_for, launch, screenshot, press, navigate, click, fill, eval, close_tab)"
                ));
            }
        };

        Ok(ActionResult {
            ok: true,
            tier,
            output: truncate(&output, 4000),
        })
    }
}

pub fn list_cdp_tabs_for_uri(uri: &str) -> Result<Vec<CdpTab>, String> {
    let host_port = extract_host_port(uri);
    list_cdp_tabs(&host_port)
}

fn extract_host_port(uri: &str) -> String {
    let rest = uri
        .strip_prefix("web://")
        .or_else(|| uri.strip_prefix("browser://"))
        .or_else(|| uri.strip_prefix("cdp://"))
        .unwrap_or("127.0.0.1:9222")
        .trim()
        .trim_end_matches('/');
    if rest.is_empty() || rest == "active" {
        "127.0.0.1:9222".to_string()
    } else if let Some(port) = rest.strip_prefix(':') {
        format!("127.0.0.1:{port}")
    } else {
        rest.to_string()
    }
}

pub fn parse_fill_payload(payload: &str) -> Result<(String, String), String> {
    let mut bracket_depth = 0usize;
    let mut split_idx = None;
    for (idx, ch) in payload.char_indices() {
        match ch {
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            '=' if bracket_depth == 0 => {
                split_idx = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let idx = split_idx
        .ok_or_else(|| "fill payload must be `<css_selector> = <value>`".to_string())?;
    let sel = payload[..idx].trim().to_string();
    let val = payload[idx + 1..].trim().to_string();
    if sel.is_empty() {
        return Err("CSS selector cannot be empty".to_string());
    }
    Ok((sel, val))
}

pub fn parse_console_payload(payload: &str, default_errors_only: bool) -> (u64, usize, bool) {
    let mut secs: u64 = 2;
    let mut tab_idx: usize = 0;
    let mut errors_only = default_errors_only;
    for tok in payload.split_whitespace() {
        let low = tok.to_ascii_lowercase();
        if low == "errors" || low == "error" || low == "--errors" {
            errors_only = true;
        } else if low == "all" {
            errors_only = false;
        } else if let Some(t) = low.strip_prefix("tab=") {
            if let Ok(n) = t.parse::<usize>() {
                tab_idx = n;
            }
        } else if let Ok(n) = low.trim_end_matches('s').parse::<u64>() {
            secs = n.clamp(1, 30);
        }
    }
    (secs, tab_idx, errors_only)
}

pub fn parse_network_payload(payload: &str) -> (u64, bool, usize) {
    let mut secs: u64 = 3;
    let mut errors_only = false;
    let mut tab_idx: usize = 0;
    for tok in payload.split_whitespace() {
        let low = tok.to_ascii_lowercase();
        if low == "errors" || low == "failed" || low == "--errors" {
            errors_only = true;
        } else if low == "all" {
            errors_only = false;
        } else if let Some(t) = low.strip_prefix("tab=") {
            if let Ok(n) = t.parse::<usize>() {
                tab_idx = n;
            }
        } else if let Ok(n) = low.trim_end_matches('s').parse::<u64>() {
            secs = n.clamp(1, 30);
        }
    }
    (secs, errors_only, tab_idx)
}

pub fn parse_screenshot_payload(payload: &str) -> (String, bool, usize) {
    let mut path: Option<String> = None;
    let mut full_page = false;
    let mut tab_idx: usize = 0;
    for tok in payload.split_whitespace() {
        let low = tok.to_ascii_lowercase();
        if low == "full" || low == "--full" || low == "fullpage" {
            full_page = true;
        } else if let Some(t) = low.strip_prefix("tab=") {
            if let Ok(n) = t.parse::<usize>() {
                tab_idx = n;
            }
        } else if path.is_none() {
            path = Some(tok.to_string());
        }
    }
    let out_path = path.unwrap_or_else(|| "/tmp/tapy-cdp-screenshot.png".to_string());
    (out_path, full_page, tab_idx)
}

pub fn parse_wait_for_payload(payload: &str) -> Result<(String, u64, usize), String> {
    let mut timeout_secs: u64 = 5;
    let mut tab_idx: usize = 0;
    let mut sel_parts: Vec<&str> = Vec::new();
    for tok in payload.split_whitespace() {
        let low = tok.to_ascii_lowercase();
        if let Some(t) = low.strip_prefix("tab=") {
            if let Ok(n) = t.parse::<usize>() {
                tab_idx = n;
                continue;
            }
        }
        if let Some(t) = low.strip_prefix("timeout=") {
            if let Ok(n) = t.trim_end_matches('s').parse::<u64>() {
                timeout_secs = n.clamp(1, 30);
                continue;
            }
        }
        sel_parts.push(tok);
    }
    // Also accept trailing numeric seconds like `#ready 10`
    if sel_parts.len() >= 2 {
        if let Ok(n) = sel_parts
            .last()
            .unwrap()
            .trim_end_matches('s')
            .parse::<u64>()
        {
            timeout_secs = n.clamp(1, 30);
            sel_parts.pop();
        }
    }
    let selector = sel_parts.join(" ").trim().to_string();
    if selector.is_empty() {
        return Err("wait_for requires a CSS selector (e.g. `#login-btn` or `.toast 10`)".into());
    }
    Ok((selector, timeout_secs, tab_idx))
}

fn list_cdp_tabs(host_port: &str) -> Result<Vec<CdpTab>, String> {
    let url = format!("http://{host_port}/json/list");
    let out = Command::new("curl")
        .args(["-sS", "--max-time", "3", &url])
        .output()
        .map_err(|e| format!("failed reaching CDP at {url}: {e}"))?;
    if !out.status.success() {
        let port = extract_local_cdp_port(host_port).unwrap_or(9222);
        let hint_target = if host_port == "127.0.0.1:9222" {
            "web".to_string()
        } else {
            format!("web://{host_port}")
        };
        return Err(format!(
            "Live browser DevTools not reachable at {host_port}. Run `tapy act {hint_target} launch \"https://example.com\"` (or launch Chrome with `--remote-debugging-port={port} --user-data-dir=/tmp/tapy-cdp-{port}`)."
        ));
    }

    let json = parse_json(&String::from_utf8_lossy(&out.stdout))
        .map_err(|e| format!("Invalid CDP JSON response: {e}"))?;
    let arr = json
        .as_array()
        .ok_or_else(|| "Expected JSON array from /json/list".to_string())?;

    let mut tabs = Vec::new();
    for item in arr {
        if item.get_str("type") != Some("page") {
            continue;
        }
        let Some(ws_url) = item.get_str("webSocketDebuggerUrl") else {
            continue;
        };
        tabs.push(CdpTab {
            id: item.get_str("id").unwrap_or("").to_string(),
            title: item.get_str("title").unwrap_or("(untitled)").to_string(),
            url: item.get_str("url").unwrap_or("").to_string(),
            ws_url: ws_url.to_string(),
        });
    }
    Ok(tabs)
}

pub fn parse_launch_payload(payload: &str) -> (String, bool) {
    let mut headless = false;
    let mut url: Option<String> = None;
    for tok in payload.split_whitespace() {
        let low = tok.to_ascii_lowercase();
        if low == "headless" || low == "--headless" {
            headless = true;
        } else if url.is_none() {
            url = Some(tok.to_string());
        }
    }
    (url.unwrap_or_else(|| "about:blank".to_string()), headless)
}

pub fn extract_local_cdp_port(host_port: &str) -> Option<u16> {
    let (host, port_str) = host_port.rsplit_once(':')?;
    let host_low = host.trim().to_ascii_lowercase();
    if host_low != "127.0.0.1" && host_low != "localhost" && host_low != "[::1]" {
        return None;
    }
    port_str.trim().parse::<u16>().ok()
}

fn find_chromium_binary() -> Option<String> {
    if let Ok(custom) = std::env::var("TAPY_CHROME_BIN") {
        let p = custom.trim();
        if !p.is_empty() && Path::new(p).exists() {
            return Some(p.to_string());
        }
    }

    let fixed_paths = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "/Applications/Arc.app/Contents/MacOS/Arc",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/brave-browser",
    ];
    for p in fixed_paths {
        if Path::new(p).exists() {
            return Some(p.to_string());
        }
    }

    let path_names = [
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
        "brave-browser",
        "microsoft-edge",
    ];
    for name in path_names {
        if let Ok(out) = Command::new("which").arg(name).output() {
            if out.status.success() {
                let resolved = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !resolved.is_empty() && Path::new(&resolved).exists() {
                    return Some(resolved);
                }
            }
        }
    }
    None
}

/// Launches an isolated Chrome/Chromium instance with `--remote-debugging-port=<port>` and
/// waits up to 8 seconds for the CDP HTTP endpoint to report a live page tab.
/// If CDP is already running at `host_port`, navigates the active tab when a URL is given.
pub fn launch_cdp_browser(host_port: &str, url: &str, headless: bool) -> Result<String, String> {
    // Idempotent: if CDP is already running on this endpoint, reuse it cleanly.
    if let Ok(tabs) = list_cdp_tabs(host_port) {
        if url != "about:blank" {
            if let Some(tab) = tabs.first() {
                let mut params = BTreeMap::new();
                params.insert("url".into(), JsonValue::String(url.to_string()));
                cdp_command(&tab.ws_url, "Page.navigate", JsonValue::Object(params))?;
                return Ok(format!(
                    "CDP already running at {host_port} ({} tab(s)); navigated tab 0 to {url}",
                    tabs.len()
                ));
            }
        }
        return Ok(format!(
            "CDP Chrome already running at {host_port} ({} open page tab(s))",
            tabs.len()
        ));
    }

    let port = extract_local_cdp_port(host_port).ok_or_else(|| {
        format!("Cannot auto-launch Chrome for non-local endpoint '{host_port}' (only 127.0.0.1 / localhost is supported)")
    })?;

    let chrome_bin = find_chromium_binary().ok_or_else(|| {
        "No Chrome/Chromium/Brave/Edge binary found. Install Google Chrome or set TAPY_CHROME_BIN=/path/to/chrome.".to_string()
    })?;

    let profile_dir = std::env::temp_dir().join(format!("tapy-cdp-{port}"));
    let _ = fs::create_dir_all(&profile_dir);

    let mut cmd = Command::new(&chrome_bin);
    cmd.arg(format!("--remote-debugging-port={port}"))
        .arg(format!("--user-data-dir={}", profile_dir.display()))
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--window-size=1280,900");
    if headless {
        cmd.arg("--headless=new");
    }
    cmd.arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning Chrome ({chrome_bin}): {e}"))?;
    let pid = child.id();

    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if let Ok(tabs) = list_cdp_tabs(host_port) {
            if let Some(first) = tabs.first() {
                let mode = if headless { "headless" } else { "visible" };
                let label = if host_port == "127.0.0.1:9222" {
                    "web://".to_string()
                } else {
                    format!("web://{host_port}")
                };
                return Ok(format!(
                    "Launched {mode} Chrome (pid {pid}) at {label} ({host_port})\n  profile: {}\n  tab [0]: {} — {}",
                    profile_dir.display(),
                    first.title,
                    first.url
                ));
            }
        }
        std::thread::sleep(Duration::from_millis(150));
    }

    Err(format!(
        "Launched Chrome (pid {pid}) but CDP did not respond at {host_port} within 8s"
    ))
}

// ---------------------------------------------------------------------------
// DevTools Capture & Actuation Operations (console, network, screenshot, wait_for, press)
// ---------------------------------------------------------------------------

pub fn capture_cdp_console(
    ws_url: &str,
    window: Duration,
    errors_only: bool,
) -> Result<String, String> {
    let mut sess = CdpSession::connect(ws_url)?;
    let _ = sess.send_command("Runtime.enable", JsonValue::Object(BTreeMap::new()))?;
    let _ = sess.send_command("Log.enable", JsonValue::Object(BTreeMap::new()));

    let deadline = Instant::now() + window;
    let mut lines: Vec<String> = Vec::new();
    let mut error_count = 0usize;
    let mut warn_count = 0usize;

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem = (deadline - now).min(Duration::from_millis(250));
        match sess.next_event(rem)? {
            Some(ev) => {
                if let Some((level, line)) = format_console_event(&ev) {
                    let is_err = level == "error" || level == "exception";
                    let is_warn = level == "warn" || level == "warning";
                    if is_err {
                        error_count += 1;
                    } else if is_warn {
                        warn_count += 1;
                    }
                    if errors_only && !is_err && !is_warn {
                        continue;
                    }
                    lines.push(redact_secrets(&line));
                    if lines.len() >= 80 {
                        break;
                    }
                }
            }
            None => {}
        }
    }

    if lines.is_empty() {
        Ok(format!(
            "No console {} captured in {}s.",
            if errors_only { "errors/warnings" } else { "events" },
            window.as_secs()
        ))
    } else {
        Ok(format!(
            "Captured {} console event(s) in {}s ({} error(s), {} warning(s)):\n{}",
            lines.len(),
            window.as_secs(),
            error_count,
            warn_count,
            lines.join("\n")
        ))
    }
}

pub fn capture_cdp_network(
    ws_url: &str,
    window: Duration,
    errors_only: bool,
) -> Result<String, String> {
    let mut sess = CdpSession::connect(ws_url)?;
    let _ = sess.send_command("Network.enable", JsonValue::Object(BTreeMap::new()))?;

    let deadline = Instant::now() + window;
    let mut pending: BTreeMap<String, NetPending> = BTreeMap::new();
    let mut lines: Vec<String> = Vec::new();
    let mut total_count = 0usize;
    let mut err_count = 0usize;

    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem = (deadline - now).min(Duration::from_millis(250));
        if let Some(ev) = sess.next_event(rem)? {
            if let Some(summary) = format_network_event(&ev, &mut pending) {
                total_count += 1;
                if summary.is_error {
                    err_count += 1;
                }
                if errors_only && !summary.is_error {
                    continue;
                }
                lines.push(redact_secrets(&summary.line));
                if lines.len() >= 80 {
                    break;
                }
            }
        }
    }

    if lines.is_empty() {
        Ok(format!(
            "No network {} observed in {}s (total seen: {total_count}).",
            if errors_only { "4xx/5xx or failed requests" } else { "requests" },
            window.as_secs()
        ))
    } else {
        Ok(format!(
            "Captured {} network event(s) in {}s ({} error/failed out of {} total):\n{}",
            lines.len(),
            window.as_secs(),
            err_count,
            total_count,
            lines.join("\n")
        ))
    }
}

pub fn capture_cdp_screenshot(
    ws_url: &str,
    out_path: &Path,
    full_page: bool,
) -> Result<String, String> {
    let mut params = BTreeMap::new();
    params.insert("format".into(), JsonValue::String("png".into()));
    if full_page {
        params.insert("captureBeyondViewport".into(), JsonValue::Bool(true));
    }
    let resp = cdp_command(ws_url, "Page.captureScreenshot", JsonValue::Object(params))?;
    if let Some(err) = resp.get("error") {
        return Err(format!(
            "CDP Page.captureScreenshot error: {}",
            err.to_json_string()
        ));
    }
    let b64 = resp
        .get("result")
        .and_then(|r| r.get_str("data"))
        .ok_or_else(|| "CDP Page.captureScreenshot returned no base64 image data".to_string())?;
    let bytes = base64_decode(b64).map_err(|e| format!("failed decoding screenshot base64: {e}"))?;
    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    fs::write(out_path, &bytes)
        .map_err(|e| format!("cannot write screenshot {}: {e}", out_path.display()))?;
    Ok(format!(
        "Saved CDP {}screenshot to {} ({} bytes)",
        if full_page { "full-page " } else { "" },
        out_path.display(),
        bytes.len()
    ))
}

pub fn cdp_wait_for(ws_url: &str, selector: &str, timeout: Duration) -> Result<String, String> {
    let mut sess = CdpSession::connect(ws_url)?;
    let started = Instant::now();
    let (wait_gone, raw_sel) = match selector.strip_prefix('!') {
        Some(rest) if !rest.trim().is_empty() => (true, rest.trim()),
        _ => (false, selector),
    };
    let esc_sel = escape_json_str(raw_sel);
    let js = if wait_gone {
        format!(
            r#"(() => {{
              const el = document.querySelector("{esc_sel}");
              if (!el) return "removed";
              const st = getComputedStyle(el);
              if (st.display === 'none' || st.visibility === 'hidden') return "hidden";
              return null;
            }})()"#
        )
    } else {
        format!(
            r#"(() => {{
              const el = document.querySelector("{esc_sel}");
              if (!el) return null;
              const txt = (el.innerText || el.value || el.getAttribute('aria-label') || '').trim().slice(0, 80);
              return el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + (txt ? ': ' + txt : '');
            }})()"#
        )
    };

    loop {
        let mut params = BTreeMap::new();
        params.insert("expression".into(), JsonValue::String(js.clone()));
        params.insert("returnByValue".into(), JsonValue::Bool(true));
        let resp = sess.send_command("Runtime.evaluate", JsonValue::Object(params))?;
        if let Some(JsonValue::String(found)) = resp
            .get("result")
            .and_then(|r| r.get("result"))
            .and_then(|r| r.get("value"))
        {
            let verb = if wait_gone { "GONE" } else { "FOUND" };
            return Ok(format!(
                "{verb} '{}' ({}) after {}ms",
                raw_sel,
                found,
                started.elapsed().as_millis()
            ));
        }
        if started.elapsed() >= timeout {
            return Err(format!(
                "Timed out after {}s waiting for selector '{selector}'",
                timeout.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn cdp_press_key(ws_url: &str, raw_key: &str) -> Result<String, String> {
    let (key, code, vk, text) = resolve_key_spec(raw_key);
    let mut sess = CdpSession::connect(ws_url)?;

    let mut down = BTreeMap::new();
    down.insert("type".into(), JsonValue::String("keyDown".into()));
    down.insert("key".into(), JsonValue::String(key.clone()));
    down.insert("code".into(), JsonValue::String(code.clone()));
    if vk > 0 {
        down.insert(
            "windowsVirtualKeyCode".into(),
            JsonValue::Number(vk as f64),
        );
        down.insert("nativeVirtualKeyCode".into(), JsonValue::Number(vk as f64));
    }
    if let Some(ref t) = text {
        down.insert("text".into(), JsonValue::String(t.clone()));
        down.insert("unmodifiedText".into(), JsonValue::String(t.clone()));
    }
    sess.send_command("Input.dispatchKeyEvent", JsonValue::Object(down))?;

    let mut up = BTreeMap::new();
    up.insert("type".into(), JsonValue::String("keyUp".into()));
    up.insert("key".into(), JsonValue::String(key.clone()));
    up.insert("code".into(), JsonValue::String(code));
    if vk > 0 {
        up.insert(
            "windowsVirtualKeyCode".into(),
            JsonValue::Number(vk as f64),
        );
    }
    sess.send_command("Input.dispatchKeyEvent", JsonValue::Object(up))?;

    Ok(format!("Pressed key '{key}'"))
}

fn resolve_key_spec(raw: &str) -> (String, String, i64, Option<String>) {
    match raw.trim().to_ascii_lowercase().as_str() {
        "enter" | "return" => ("Enter".into(), "Enter".into(), 13, Some("\r".into())),
        "escape" | "esc" => ("Escape".into(), "Escape".into(), 27, None),
        "tab" => ("Tab".into(), "Tab".into(), 9, Some("\t".into())),
        "backspace" => ("Backspace".into(), "Backspace".into(), 8, None),
        "delete" | "del" => ("Delete".into(), "Delete".into(), 46, None),
        "space" | " " => (" ".into(), "Space".into(), 32, Some(" ".into())),
        "arrowup" | "up" => ("ArrowUp".into(), "ArrowUp".into(), 38, None),
        "arrowdown" | "down" => ("ArrowDown".into(), "ArrowDown".into(), 40, None),
        "arrowleft" | "left" => ("ArrowLeft".into(), "ArrowLeft".into(), 37, None),
        "arrowright" | "right" => ("ArrowRight".into(), "ArrowRight".into(), 39, None),
        "home" => ("Home".into(), "Home".into(), 36, None),
        "end" => ("End".into(), "End".into(), 35, None),
        "pageup" => ("PageUp".into(), "PageUp".into(), 33, None),
        "pagedown" => ("PageDown".into(), "PageDown".into(), 34, None),
        _ => {
            let trimmed = raw.trim();
            let first = trimmed.chars().next().unwrap_or(' ');
            let vk = if first.is_ascii() {
                first.to_ascii_uppercase() as i64
            } else {
                0
            };
            let code = if first.is_ascii_alphabetic() {
                format!("Key{}", first.to_ascii_uppercase())
            } else if first.is_ascii_digit() {
                format!("Digit{first}")
            } else {
                trimmed.to_string()
            };
            (trimmed.to_string(), code, vk, Some(trimmed.to_string()))
        }
    }
}

/// Formats CDP `Runtime.consoleAPICalled`, `Runtime.exceptionThrown`, and `Log.entryAdded` events.
pub fn format_console_event(ev: &JsonValue) -> Option<(String, String)> {
    let method = ev.get_str("method")?;
    let params = ev.get("params")?;
    match method {
        "Runtime.consoleAPICalled" => {
            let level = params.get_str("type").unwrap_or("log").to_ascii_lowercase();
            let args = params
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .map(|a| {
                            if let Some(s) = a.get_str("value") {
                                s.to_string()
                            } else if let Some(d) = a.get_str("description") {
                                d.to_string()
                            } else if let Some(v) = a.get("value") {
                                v.to_json_string()
                            } else {
                                a.get_str("type").unwrap_or("object").to_string()
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            Some((level.clone(), format!("[console:{level}] {args}")))
        }
        "Runtime.exceptionThrown" => {
            let det = params.get("exceptionDetails")?;
            let text = det
                .get("exception")
                .and_then(|e| e.get_str("description"))
                .or_else(|| det.get_str("text"))
                .unwrap_or("Uncaught exception");
            let url = det.get_str("url").unwrap_or("");
            let line = match det.get("lineNumber") {
                Some(JsonValue::Number(n)) => format!(":{}", (*n as i64) + 1),
                _ => String::new(),
            };
            let loc = if url.is_empty() {
                String::new()
            } else {
                format!(" ({url}{line})")
            };
            Some(("exception".into(), format!("[exception] {text}{loc}")))
        }
        "Log.entryAdded" => {
            let entry = params.get("entry")?;
            let level = entry.get_str("level").unwrap_or("info").to_ascii_lowercase();
            let source = entry.get_str("source").unwrap_or("browser");
            let text = entry.get_str("text").unwrap_or("");
            let url = entry.get_str("url").unwrap_or("");
            let loc = if url.is_empty() {
                String::new()
            } else {
                format!(" ({url})")
            };
            Some((level.clone(), format!("[log:{source}:{level}] {text}{loc}")))
        }
        _ => None,
    }
}

/// Formats CDP `Network.requestWillBeSent`, `Network.responseReceived`, and `Network.loadingFailed` events.
pub fn format_network_event(
    ev: &JsonValue,
    pending: &mut BTreeMap<String, NetPending>,
) -> Option<NetworkEventSummary> {
    let method = ev.get_str("method")?;
    let params = ev.get("params")?;
    let req_id = params.get_str("requestId").unwrap_or("").to_string();

    match method {
        "Network.requestWillBeSent" => {
            if let Some(req) = params.get("request") {
                let m = req.get_str("method").unwrap_or("GET").to_string();
                let u = req.get_str("url").unwrap_or("").to_string();
                if !req_id.is_empty() && !u.is_empty() {
                    pending.insert(
                        req_id,
                        NetPending {
                            method: m,
                            url: u,
                            started_at: Instant::now(),
                        },
                    );
                }
            }
            None
        }
        "Network.responseReceived" => {
            let resp = params.get("response")?;
            let status = match resp.get("status") {
                Some(JsonValue::Number(n)) => *n as u16,
                _ => 0,
            };
            let url = resp.get_str("url").unwrap_or("");
            let mime = resp.get_str("mimeType").unwrap_or("");
            let (http_method, elapsed_ms) = match pending.remove(&req_id) {
                Some(p) => (p.method, p.started_at.elapsed().as_millis()),
                None => ("GET".into(), 0),
            };
            let is_error = status >= 400;
            let tag = if is_error { "ERR" } else { "OK " };
            Some(NetworkEventSummary {
                is_error,
                line: format!("[{tag} {status}] {http_method} {url} ({mime}, {elapsed_ms}ms)"),
            })
        }
        "Network.loadingFailed" => {
            let err_text = params.get_str("errorText").unwrap_or("net::ERR_FAILED");
            let blocked = params
                .get_str("blockedReason")
                .map(|b| format!(" blocked={b}"))
                .unwrap_or_default();
            let (http_method, url) = match pending.remove(&req_id) {
                Some(p) => (p.method, p.url),
                None => ("REQ".into(), "(unknown url)".into()),
            };
            Some(NetworkEventSummary {
                is_error: true,
                line: format!("[FAIL] {http_method} {url} — {err_text}{blocked}"),
            })
        }
        _ => None,
    }
}

fn cdp_eval(ws_url: &str, expression: &str) -> Result<String, String> {
    let mut params = BTreeMap::new();
    params.insert("expression".into(), JsonValue::String(expression.to_string()));
    params.insert("returnByValue".into(), JsonValue::Bool(true));
    params.insert("awaitPromise".into(), JsonValue::Bool(true));

    let resp = cdp_command(ws_url, "Runtime.evaluate", JsonValue::Object(params))?;
    if let Some(exc) = resp.get("result").and_then(|r| r.get("exceptionDetails")) {
        return Err(format!("JS exception: {}", exc.to_json_string()));
    }
    let val = resp
        .get("result")
        .and_then(|r| r.get("result"))
        .and_then(|r| r.get("value"));
    match val {
        Some(JsonValue::String(s)) => Ok(s.clone()),
        Some(other) => Ok(other.to_json_string()),
        None => Ok("(undefined)".to_string()),
    }
}

fn cdp_command(ws_url: &str, method: &str, params: JsonValue) -> Result<JsonValue, String> {
    let mut sess = CdpSession::connect(ws_url)?;
    sess.send_command(method, params)
}

// ---------------------------------------------------------------------------
// Persistent Zero-Dependency RFC 6455 WebSocket CDP Session
// ---------------------------------------------------------------------------

pub struct CdpSession {
    stream: TcpStream,
    next_id: u64,
    pending_events: VecDeque<JsonValue>,
}

impl CdpSession {
    pub fn connect(ws_url: &str) -> Result<Self, String> {
        let rest = ws_url
            .strip_prefix("ws://")
            .ok_or_else(|| format!("Only local ws:// CDP URLs are supported (got '{ws_url}')"))?;
        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };

        let mut stream = TcpStream::connect(host_port)
            .map_err(|e| format!("cannot connect to CDP WebSocket {host_port}: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let handshake = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host_port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(handshake.as_bytes())
            .map_err(|e| format!("WebSocket handshake write error: {e}"))?;

        let mut header_buf = Vec::new();
        let mut one = [0u8; 1];
        while !header_buf.ends_with(b"\r\n\r\n") && header_buf.len() < 4096 {
            stream
                .read_exact(&mut one)
                .map_err(|e| format!("WebSocket handshake read error: {e}"))?;
            header_buf.push(one[0]);
        }
        let header_str = String::from_utf8_lossy(&header_buf);
        if !header_str.contains("101") {
            return Err(format!("WebSocket upgrade rejected: {header_str}"));
        }

        Ok(Self {
            stream,
            next_id: 1,
            pending_events: VecDeque::new(),
        })
    }

    pub fn send_command(&mut self, method: &str, params: JsonValue) -> Result<JsonValue, String> {
        let id = self.next_id;
        self.next_id += 1;
        let mut req = BTreeMap::new();
        req.insert("id".into(), JsonValue::Number(id as f64));
        req.insert("method".into(), JsonValue::String(method.to_string()));
        req.insert("params".into(), params);
        let payload = JsonValue::Object(req).to_json_string();
        write_ws_masked_frame(&mut self.stream, 0x81, payload.as_bytes())?;

        let _ = self.stream.set_read_timeout(Some(Duration::from_secs(8)));
        for _ in 0..120 {
            let Some(text) = read_ws_message(&mut self.stream)? else {
                return Err(format!("CDP WebSocket closed while waiting for '{method}'"));
            };
            if let Ok(json) = parse_json(&text) {
                if let Some(JsonValue::Number(n)) = json.get("id") {
                    if (*n as u64) == id {
                        return Ok(json);
                    }
                } else {
                    self.pending_events.push_back(json);
                }
            }
        }
        Err(format!("Timed out waiting for CDP response to '{method}'"))
    }

    /// Reads the next CDP event (draining any buffered events first). Returns `Ok(None)` on timeout.
    pub fn next_event(&mut self, timeout: Duration) -> Result<Option<JsonValue>, String> {
        if let Some(ev) = self.pending_events.pop_front() {
            return Ok(Some(ev));
        }
        let _ = self.stream.set_read_timeout(Some(timeout.max(Duration::from_millis(10))));
        match read_ws_message_timeout(&mut self.stream)? {
            WsRead::Message(text) => Ok(parse_json(&text).ok()),
            WsRead::Timeout => Ok(None),
            WsRead::Closed => Err("CDP WebSocket closed by browser".into()),
        }
    }
}

enum WsRead {
    Message(String),
    Timeout,
    Closed,
}

fn write_ws_masked_frame(stream: &mut TcpStream, first_byte: u8, data: &[u8]) -> Result<(), String> {
    let mut frame = Vec::with_capacity(data.len() + 14);
    frame.push(first_byte);
    let len = data.len();
    if len < 126 {
        frame.push(0x80 | (len as u8));
    } else if len <= 65535 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mask: [u8; 4] = [0x54, 0x41, 0x50, 0x59]; // "TAPY"
    frame.extend_from_slice(&mask);
    for (i, &b) in data.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    stream
        .write_all(&frame)
        .map_err(|e| format!("WebSocket write frame error: {e}"))
}

fn read_ws_message(stream: &mut TcpStream) -> Result<Option<String>, String> {
    match read_ws_message_timeout(stream)? {
        WsRead::Message(s) => Ok(Some(s)),
        WsRead::Closed => Ok(None),
        WsRead::Timeout => Err("WebSocket read timed out".into()),
    }
}

/// Reads a full RFC 6455 text message (handling multi-frame fragmentation and Ping/Pong).
fn read_ws_message_timeout(stream: &mut TcpStream) -> Result<WsRead, String> {
    let mut assembled: Vec<u8> = Vec::new();
    let mut started = false;

    loop {
        let mut head = [0u8; 2];
        match stream.read_exact(&mut head) {
            Ok(()) => {}
            Err(e)
                if !started
                    && matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
            {
                return Ok(WsRead::Timeout);
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Ok(WsRead::Closed);
            }
            Err(e) => return Err(format!("WebSocket read header error: {e}")),
        }

        let fin = (head[0] & 0x80) != 0;
        let opcode = head[0] & 0x0F;
        let masked = (head[1] & 0x80) != 0;
        let mut len = (head[1] & 0x7F) as u64;

        if len == 126 {
            let mut ext = [0u8; 2];
            stream
                .read_exact(&mut ext)
                .map_err(|e| format!("WebSocket read len16 error: {e}"))?;
            len = u16::from_be_bytes(ext) as u64;
        } else if len == 127 {
            let mut ext = [0u8; 8];
            stream
                .read_exact(&mut ext)
                .map_err(|e| format!("WebSocket read len64 error: {e}"))?;
            len = u64::from_be_bytes(ext);
        }
        if len > MAX_WS_FRAME_BYTES || (assembled.len() as u64).saturating_add(len) > MAX_WS_FRAME_BYTES {
            return Err("WebSocket frame exceeds 16 MiB safety cap".to_string());
        }

        let mut mask_key = [0u8; 4];
        if masked {
            stream
                .read_exact(&mut mask_key)
                .map_err(|e| format!("WebSocket read mask error: {e}"))?;
        }
        let mut payload = vec![0u8; len as usize];
        if len > 0 {
            stream
                .read_exact(&mut payload)
                .map_err(|e| format!("WebSocket read payload error: {e}"))?;
        }
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask_key[i % 4];
            }
        }

        match opcode {
            0x8 => return Ok(WsRead::Closed),
            0x9 => {
                // Reply to Ping with masked Pong frame (0x8A)
                let _ = write_ws_masked_frame(stream, 0x8A, &payload);
                continue;
            }
            0xA => continue, // Ignore Pong
            0x0 | 0x1 | 0x2 => {
                started = true;
                assembled.extend_from_slice(&payload);
                if fin {
                    return Ok(WsRead::Message(
                        String::from_utf8_lossy(&assembled).into_owned(),
                    ));
                }
            }
            _ => continue,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn write_server_ws_frame(stream: &mut TcpStream, first_byte: u8, data: &[u8]) {
        let mut frame = Vec::new();
        frame.push(first_byte);
        let len = data.len();
        if len < 126 {
            frame.push(len as u8);
        } else {
            frame.push(126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        }
        frame.extend_from_slice(data);
        stream.write_all(&frame).unwrap();
    }

    fn spawn_mock_cdp_server(
        handler: impl FnOnce(&mut TcpStream) + Send + 'static,
    ) -> Option<String> {
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return None,
            Err(e) => panic!("unexpected bind error: {e}"),
        };
        let addr = listener.local_addr().unwrap();
        // Verify loopback connect is permitted in this sandbox before spawning.
        match TcpStream::connect(addr) {
            Ok(probe) => {
                drop(probe);
                let _ = listener.accept();
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return None,
            Err(e) => panic!("unexpected loopback probe error: {e}"),
        }
        thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut hdr = Vec::new();
            let mut b = [0u8; 1];
            while !hdr.ends_with(b"\r\n\r\n") {
                sock.read_exact(&mut b).unwrap();
                hdr.push(b[0]);
            }
            sock.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
            )
            .unwrap();
            handler(&mut sock);
        });
        Some(format!("ws://{addr}/devtools/page/1"))
    }

    #[test]
    fn parses_fill_payload_and_classifies_browser_safety() {
        let (sel, val) = parse_fill_payload("input[name=q] = hello world").unwrap();
        assert_eq!(sel, "input[name=q]");
        assert_eq!(val, "hello world");

        let drv = BrowserDriver;
        assert!(drv.can_handle("web://"));
        assert!(drv.can_handle("web://127.0.0.1:9222"));
        assert!(drv.can_handle("browser://"));
        assert!(drv.can_handle("cdp://127.0.0.1:9222"));
        assert_eq!(extract_host_port("web://"), "127.0.0.1:9222");
        assert_eq!(extract_host_port("web://:9333"), "127.0.0.1:9333");
        assert_eq!(extract_host_port("web://10.0.0.2:9222"), "10.0.0.2:9222");

        for read_act in ["read_dom", "console", "network", "wait_for"] {
            let req = ActionRequest {
                uri: "cdp://127.0.0.1:9222".into(),
                action: read_act.into(),
                payload: String::new(),
            };
            assert_eq!(drv.classify_safety(&req), SafetyTier::Read);
        }

        for mut_act in ["launch", "open", "click", "press", "screenshot", "navigate"] {
            let req = ActionRequest {
                uri: "cdp://127.0.0.1:9222".into(),
                action: mut_act.into(),
                payload: String::new(),
            };
            assert_eq!(drv.classify_safety(&req), SafetyTier::Mutate);
        }

        let close_req = ActionRequest {
            uri: "cdp://127.0.0.1:9222".into(),
            action: "close_tab".into(),
            payload: "0".into(),
        };
        assert_eq!(drv.classify_safety(&close_req), SafetyTier::Destructive);

        let (sel2, secs, tab) = parse_wait_for_payload("#login-btn 8 tab=2").unwrap();
        assert_eq!((sel2.as_str(), secs, tab), ("#login-btn", 8, 2));
        assert_eq!(
            parse_screenshot_payload("/tmp/a.png full tab=1"),
            ("/tmp/a.png".into(), true, 1)
        );
        assert_eq!(parse_console_payload("errors 4 tab=3", false), (4, 3, true));
        assert_eq!(parse_network_payload("errors 5 tab=2"), (5, true, 2));
        assert_eq!(
            resolve_key_spec("enter"),
            ("Enter".into(), "Enter".into(), 13, Some("\r".into()))
        );
        assert_eq!(
            resolve_key_spec("Escape"),
            ("Escape".into(), "Escape".into(), 27, None)
        );
        assert_eq!(parse_launch_payload(""), ("about:blank".into(), false));
        assert_eq!(
            parse_launch_payload("https://example.com headless"),
            ("https://example.com".into(), true)
        );
        assert_eq!(
            parse_launch_payload("--headless http://127.0.0.1:3000"),
            ("http://127.0.0.1:3000".into(), true)
        );
        assert_eq!(extract_local_cdp_port("127.0.0.1:9222"), Some(9222));
        assert_eq!(extract_local_cdp_port("localhost:9333"), Some(9333));
        assert_eq!(extract_local_cdp_port("10.0.0.5:9222"), None);
    }

    #[test]
    fn formats_console_and_network_events_with_redaction() {
        let ev_console = parse_json(
            r#"{"method":"Runtime.consoleAPICalled","params":{"type":"error","args":[{"value":"Auth failed: Bearer tok_super_secret_123"}]}}"#,
        )
        .unwrap();
        let (lvl, msg) = format_console_event(&ev_console).unwrap();
        assert_eq!(lvl, "error");
        let redacted = redact_secrets(&msg);
        assert!(!redacted.contains("tok_super_secret_123"));

        let ev_exc = parse_json(
            r#"{"method":"Runtime.exceptionThrown","params":{"exceptionDetails":{"text":"Uncaught ReferenceError","url":"main.js","lineNumber":9}}}"#,
        )
        .unwrap();
        let (lvl2, msg2) = format_console_event(&ev_exc).unwrap();
        assert_eq!(lvl2, "exception");
        assert!(msg2.contains("main.js:10"));

        let mut pending: BTreeMap<String, NetPending> = BTreeMap::new();
        let ev_req = parse_json(
            r#"{"method":"Network.requestWillBeSent","params":{"requestId":"req1","type":"Fetch","request":{"method":"POST","url":"http://127.0.0.1:3000/api/checkout"}}}"#,
        )
        .unwrap();
        assert!(format_network_event(&ev_req, &mut pending).is_none());

        let ev_resp = parse_json(
            r#"{"method":"Network.responseReceived","params":{"requestId":"req1","type":"Fetch","response":{"url":"http://127.0.0.1:3000/api/checkout","status":502,"mimeType":"application/json"}}}"#,
        )
        .unwrap();
        let summary = format_network_event(&ev_resp, &mut pending).unwrap();
        assert!(summary.is_error);
        assert!(summary.line.contains("[ERR 502] POST http://127.0.0.1:3000/api/checkout"));
    }

    #[test]
    fn cdp_session_captures_console_network_fragmented_frames_and_screenshot() {
        // 1. Console + exception capture over mock WebSocket (with fragmented frame!)
        let Some(ws_console) = spawn_mock_cdp_server(|sock| {
            // Read Runtime.enable
            let _ = read_ws_message(sock);
            write_server_ws_frame(sock, 0x81, br#"{"id":1,"result":{}}"#);
            // Read Log.enable
            let _ = read_ws_message(sock);
            // Send a fragmented console error frame (FIN=0, then continuation FIN=1)
            let ev1 = br#"{"method":"Runtime.consoleAPICalled","params":{"type":"error","args":[{"value":"Boom: Bearer secret_tok_999"}]}}"#;
            let mid = ev1.len() / 2;
            write_server_ws_frame(sock, 0x01, &ev1[..mid]);
            write_server_ws_frame(sock, 0x80, &ev1[mid..]);
            write_server_ws_frame(sock, 0x81, br#"{"id":2,"result":{}}"#);
            // Send uncaught exception event
            write_server_ws_frame(
                sock,
                0x81,
                br#"{"method":"Runtime.exceptionThrown","params":{"exceptionDetails":{"text":"Uncaught TypeError","url":"app.js","lineNumber":41}}}"#,
            );
            thread::sleep(Duration::from_millis(1200));
        }) else {
            return;
        };
        let console_out = capture_cdp_console(&ws_console, Duration::from_secs(1), false).unwrap();
        assert!(console_out.contains("[console:error]"), "got: {console_out}");
        assert!(!console_out.contains("secret_tok_999"), "Bearer secret must be redacted");
        assert!(console_out.contains("[exception] Uncaught TypeError (app.js:42)"));

        // 2. Network 500 + loadingFailed capture over mock WebSocket
        let ws_net = spawn_mock_cdp_server(|sock| {
            let _ = read_ws_message(sock);
            write_server_ws_frame(sock, 0x81, br#"{"id":1,"result":{}}"#);
            write_server_ws_frame(
                sock,
                0x81,
                br#"{"method":"Network.requestWillBeSent","params":{"requestId":"r1","request":{"method":"POST","url":"http://127.0.0.1:3000/api/pay"}}}"#,
            );
            write_server_ws_frame(
                sock,
                0x81,
                br#"{"method":"Network.responseReceived","params":{"requestId":"r1","response":{"url":"http://127.0.0.1:3000/api/pay","status":500,"mimeType":"application/json"}}}"#,
            );
            write_server_ws_frame(
                sock,
                0x81,
                br#"{"method":"Network.loadingFailed","params":{"requestId":"r2","errorText":"net::ERR_CONNECTION_REFUSED"}}"#,
            );
            thread::sleep(Duration::from_millis(1200));
        })
        .unwrap();
        let net_out = capture_cdp_network(&ws_net, Duration::from_secs(1), true).unwrap();
        assert!(net_out.contains("[ERR 500] POST http://127.0.0.1:3000/api/pay"));
        assert!(net_out.contains("[FAIL]"));

        // 3. Screenshot base64 decode & write
        let ws_shot = spawn_mock_cdp_server(|sock| {
            let _ = read_ws_message(sock);
            // Base64 of "PNGDATA!" = "UE5HREFUQSE="
            write_server_ws_frame(sock, 0x81, br#"{"id":1,"result":{"data":"UE5HREFUQSE="}}"#);
        })
        .unwrap();
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let shot_path = std::env::temp_dir().join(format!("tapy_cdp_shot_{nanos}.png"));
        let shot_out = capture_cdp_screenshot(&ws_shot, &shot_path, true).unwrap();
        assert!(shot_out.contains("full-page screenshot"));
        assert_eq!(fs::read(&shot_path).unwrap(), b"PNGDATA!");
        let _ = fs::remove_file(&shot_path);

        // 4. wait_for polls until selector appears
        let ws_wait = spawn_mock_cdp_server(|sock| {
            let _ = read_ws_message(sock);
            write_server_ws_frame(
                sock,
                0x81,
                br#"{"id":1,"result":{"result":{"type":"object","subtype":"null","value":null}}}"#,
            );
            let _ = read_ws_message(sock);
            write_server_ws_frame(
                sock,
                0x81,
                br#"{"id":2,"result":{"result":{"type":"string","value":"button#go: Submit"}}}"#,
            );
        })
        .unwrap();
        let wait_out = cdp_wait_for(&ws_wait, "button#go", Duration::from_secs(3)).unwrap();
        assert!(
            wait_out.contains("FOUND 'button#go' (button#go: Submit)"),
            "got: {wait_out}"
        );

        // 5. press dispatches keyDown + keyUp
        let ws_press = spawn_mock_cdp_server(|sock| {
            let m1 = read_ws_message(sock).unwrap();
            if let Some(s) = m1 {
                assert!(s.contains("keyDown") && s.contains("Enter"));
            }
            write_server_ws_frame(sock, 0x81, br#"{"id":1,"result":{}}"#);
            let m2 = read_ws_message(sock).unwrap();
            if let Some(s) = m2 {
                assert!(s.contains("keyUp") && s.contains("Enter"));
            }
            write_server_ws_frame(sock, 0x81, br#"{"id":2,"result":{}}"#);
        })
        .unwrap();
        let press_out = cdp_press_key(&ws_press, "Enter").unwrap();
        assert!(press_out.contains("Enter"));
    }
}

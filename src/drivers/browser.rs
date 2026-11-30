use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::time::Duration;

use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};
use crate::json::{escape_json_str, parse_json, JsonValue};

/// Zero-dependency live Chrome DevTools Protocol (CDP) Browser driver (`cdp://...` & `browser://...`).
/// Includes a tiny built-in RFC 6455 WebSocket client over `TcpStream` to read DOM, navigate, click, fill forms, and evaluate JS.
pub struct BrowserDriver;

#[derive(Debug, Clone)]
struct CdpTab {
    id: String,
    title: String,
    url: String,
    ws_url: String,
}

impl TargetDriver for BrowserDriver {
    fn name(&self) -> &'static str {
        "browser"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("cdp://") || uri.starts_with("browser://")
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
                "read_dom [tab_idx] (read) — extract page text, title & interactive elements".into(),
                "navigate <url> (mutate) — navigate active tab to URL".into(),
                "click <css_selector_or_text> (mutate) — click button/link on active page".into(),
                "fill <css_selector> = <value> (mutate) — fill an input field on active page".into(),
                "eval <js_expression> (mutate) — evaluate JS on active page".into(),
                "close_tab [tab_idx] (destructive) — close a browser tab".into(),
            ],
            details: truncate(&details, 2800),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        match req.action.trim().to_ascii_lowercase().as_str() {
            "tabs" | "list" | "read_dom" | "dom" | "text" => SafetyTier::Read,
            "navigate" | "goto" | "click" | "fill" | "eval" => SafetyTier::Mutate,
            "close_tab" | "close" => SafetyTier::Destructive,
            _ => SafetyTier::Mutate,
        }
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let host_port = extract_host_port(&req.uri);
        let action = req.action.trim().to_ascii_lowercase();
        let tier = self.classify_safety(req);
        let tabs = list_cdp_tabs(&host_port)?;

        if action == "tabs" || action == "list" {
            let mut out = String::new();
            for (i, t) in tabs.iter().enumerate() {
                out.push_str(&format!("[{i}] {} — {}\n", t.title, t.url));
            }
            return Ok(ActionResult {
                ok: true,
                tier,
                output: if out.is_empty() { "(no page tabs open)".into() } else { out },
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
                    "Unsupported browser action '{other}' (supported: tabs, read_dom, navigate, click, fill, eval, close_tab)"
                ));
            }
        };

        Ok(ActionResult {
            ok: true,
            tier,
            output: truncate(&output, 3500),
        })
    }
}

fn extract_host_port(uri: &str) -> String {
    let rest = uri
        .strip_prefix("cdp://")
        .or_else(|| uri.strip_prefix("browser://"))
        .unwrap_or("127.0.0.1:9222")
        .trim()
        .trim_end_matches('/');
    if rest.is_empty() || rest == "active" {
        "127.0.0.1:9222".to_string()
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

fn list_cdp_tabs(host_port: &str) -> Result<Vec<CdpTab>, String> {
    let url = format!("http://{host_port}/json/list");
    let out = Command::new("curl")
        .args(["-sS", "--max-time", "3", &url])
        .output()
        .map_err(|e| format!("failed reaching CDP at {url}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "Chrome DevTools (CDP) not reachable at {host_port}. Launch Chrome with `--remote-debugging-port=9222`."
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

/// Minimal zero-dependency RFC 6455 WebSocket client for single-request CDP commands.
fn cdp_command(ws_url: &str, method: &str, params: JsonValue) -> Result<JsonValue, String> {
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

    // Read HTTP 101 response header byte-by-byte until `\r\n\r\n` so we don't over-read frame bytes.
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

    // Build and send masked client text frame (id = 1)
    let mut req = BTreeMap::new();
    req.insert("id".into(), JsonValue::Number(1.0));
    req.insert("method".into(), JsonValue::String(method.to_string()));
    req.insert("params".into(), params);
    let payload = JsonValue::Object(req).to_json_string();
    write_ws_masked_text_frame(&mut stream, payload.as_bytes())?;

    // Read frames until we receive response for id == 1 (skipping CDP events)
    for _ in 0..25 {
        let text = read_ws_text_frame(&mut stream)?;
        if let Ok(json) = parse_json(&text) {
            if let Some(JsonValue::Number(n)) = json.get("id") {
                if (*n as i64) == 1 {
                    return Ok(json);
                }
            }
        }
    }
    Err("Timed out waiting for CDP response id=1".to_string())
}

fn write_ws_masked_text_frame(stream: &mut TcpStream, data: &[u8]) -> Result<(), String> {
    let mut frame = Vec::with_capacity(data.len() + 14);
    frame.push(0x81); // FIN + Text frame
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

fn read_ws_text_frame(stream: &mut TcpStream) -> Result<String, String> {
    let mut head = [0u8; 2];
    stream
        .read_exact(&mut head)
        .map_err(|e| format!("WebSocket read header error: {e}"))?;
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
    if len > 2 * 1024 * 1024 {
        return Err("WebSocket frame too large".to_string());
    }
    let mut mask_key = [0u8; 4];
    if masked {
        stream
            .read_exact(&mut mask_key)
            .map_err(|e| format!("WebSocket read mask error: {e}"))?;
    }
    let mut payload = vec![0u8; len as usize];
    stream
        .read_exact(&mut payload)
        .map_err(|e| format!("WebSocket read payload error: {e}"))?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask_key[i % 4];
        }
    }
    Ok(String::from_utf8_lossy(&payload).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fill_payload_and_classifies_browser_safety() {
        let (sel, val) = parse_fill_payload("input[name=q] = hello world").unwrap();
        assert_eq!(sel, "input[name=q]");
        assert_eq!(val, "hello world");

        let drv = BrowserDriver;
        assert!(drv.can_handle("cdp://127.0.0.1:9222"));

        let read_req = ActionRequest {
            uri: "cdp://127.0.0.1:9222".into(),
            action: "read_dom".into(),
            payload: String::new(),
        };
        assert_eq!(drv.classify_safety(&read_req), SafetyTier::Read);

        let click_req = ActionRequest {
            uri: "cdp://127.0.0.1:9222".into(),
            action: "click".into(),
            payload: "#submit".into(),
        };
        assert_eq!(drv.classify_safety(&click_req), SafetyTier::Mutate);

        let close_req = ActionRequest {
            uri: "cdp://127.0.0.1:9222".into(),
            action: "close_tab".into(),
            payload: "0".into(),
        };
        assert_eq!(drv.classify_safety(&close_req), SafetyTier::Destructive);
    }
}

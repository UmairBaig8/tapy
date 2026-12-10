use std::process::Command;

use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};
use crate::json::parse_json;

/// Universal HTTP/REST/OpenAPI driver (works for local servers & HTTPS APIs via system `curl`).
pub struct HttpDriver;

impl TargetDriver for HttpDriver {
    fn name(&self) -> &'static str {
        "http"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("http://") || uri.starts_with("https://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let base = uri.trim_end_matches('/');
        let mut details = String::new();
        let mut discovered_endpoints = Vec::new();

        // Probe OpenAPI / Swagger specs first.
        for spec_path in ["/openapi.json", "/swagger.json"] {
            if let Ok((status, body)) = curl_request("GET", &format!("{base}{spec_path}"), "") {
                if (200..300).contains(&status) {
                    if let Ok(json) = parse_json(&body) {
                        if let Some(paths) = json.get("paths").and_then(|p| p.as_object()) {
                            for (route, methods) in paths.iter().take(25) {
                                let verb_list: Vec<String> = methods
                                    .as_object()
                                    .map(|m| m.keys().map(|k| k.to_ascii_uppercase()).collect())
                                    .unwrap_or_default();
                                discovered_endpoints
                                    .push(format!("{} {}", verb_list.join("/"), route));
                            }
                            details.push_str(&format!(
                                "OpenAPI spec at {spec_path}:\n{}\n",
                                discovered_endpoints.join("\n")
                            ));
                            break;
                        }
                    }
                }
            }
        }

        // Probe `/` first (handles Vite/Next/SPA dev servers cleanly), then `/health` only if it looks like a distinct API endpoint.
        if details.is_empty() {
            if let Ok((status, body)) = curl_request("GET", &format!("{base}/"), "") {
                let is_vite = body.contains("/@vite/client") || body.contains("vite");
                let title = extract_html_title(&body);
                if let Some(t) = title {
                    details.push_str(&format!(
                        "GET / -> HTTP {status} (HTML page · title: \"{t}\"{})\n{}\n",
                        if is_vite { " · Vite dev server" } else { "" },
                        truncate(&body, 500)
                    ));
                } else {
                    details.push_str(&format!(
                        "GET / -> HTTP {status}\n{}\n",
                        truncate(&body, 600)
                    ));
                }
            }
            if let Ok((status, body)) = curl_request("GET", &format!("{base}/health"), "") {
                let trimmed = body.trim_start();
                let is_spa_html = trimmed.starts_with("<!") || trimmed.starts_with("<html");
                if (200..300).contains(&status) && !is_spa_html {
                    details.push_str(&format!(
                        "GET /health -> HTTP {status}\n{}\n",
                        truncate(&body, 400)
                    ));
                }
            }
        }

        let summary = if !discovered_endpoints.is_empty() {
            format!(
                "HTTP API at {base} ({} OpenAPI route(s) discovered)",
                discovered_endpoints.len()
            )
        } else {
            format!("HTTP service at {base}")
        };

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary,
            capabilities: vec![
                "GET <path> (read)".into(),
                "POST/PUT/PATCH <path> with JSON payload (mutate)".into(),
                "DELETE <path> (destructive)".into(),
            ],
            details: truncate(&details, 3000),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        let (method, _) = parse_method_and_path(&req.action);
        match method.as_str() {
            "GET" | "HEAD" | "OPTIONS" => SafetyTier::Read,
            "DELETE" => SafetyTier::Destructive,
            _ => SafetyTier::Mutate,
        }
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let (method, path) = parse_method_and_path(&req.action);
        let tier = self.classify_safety(req);
        let url = if path.starts_with("http://") || path.starts_with("https://") {
            path
        } else if path.is_empty() {
            req.uri.clone()
        } else {
            let base = req.uri.trim_end_matches('/');
            let rel = if path.starts_with('/') {
                path
            } else {
                format!("/{path}")
            };
            format!("{base}{rel}")
        };

        let (status, body) = curl_request(&method, &url, &req.payload)?;
        Ok(ActionResult {
            ok: (200..400).contains(&status),
            tier,
            output: format!("HTTP {status}\n{}", truncate(&body, 3500)),
        })
    }
}

fn parse_method_and_path(action: &str) -> (String, String) {
    let trimmed = action.trim();
    if trimmed.is_empty() {
        return ("GET".to_string(), "/".to_string());
    }
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let first = parts.next().unwrap_or("GET").to_ascii_uppercase();
    let rest = parts.next().unwrap_or("").trim().to_string();
    match first.as_str() {
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" => (first, rest),
        _ => ("GET".to_string(), trimmed.to_string()),
    }
}

fn curl_request(method: &str, url: &str, payload: &str) -> Result<(u16, String), String> {
    let marker = "\n__TAPY_HTTP_STATUS__:";
    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS",
        "--max-time",
        "8",
        "-A",
        concat!("tapy/", env!("CARGO_PKG_VERSION"), " (https://github.com/UmairBaig8/tapy)"),
        "-X",
        method,
        "-w",
        &format!("{marker}%{{http_code}}"),
    ]);

    if !payload.trim().is_empty() {
        cmd.args(["-H", "Content-Type: application/json", "-d", payload]);
    }
    cmd.arg(url);

    let out = cmd
        .output()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("curl failed with status {}", out.status)
        } else {
            err
        });
    }

    let full = String::from_utf8_lossy(&out.stdout);
    let (body, status_str) = full
        .rsplit_once(marker)
        .ok_or_else(|| "could not parse HTTP status from curl".to_string())?;
    let status: u16 = status_str.trim().parse().unwrap_or(0);
    Ok((status, body.trim().to_string()))
}

fn extract_html_title(html: &str) -> Option<String> {
    let low = html.to_ascii_lowercase();
    let start = low.find("<title")?;
    let after_open = html[start..].find('>')? + start + 1;
    let end = low[after_open..].find("</title>")? + after_open;
    let title = html[after_open..end].split_whitespace().collect::<Vec<_>>().join(" ");
    if title.is_empty() {
        None
    } else {
        Some(title)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_methods_and_classifies_safety() {
        assert_eq!(
            extract_html_title("<html><head><title>  Vite + React  </title></head></html>").as_deref(),
            Some("Vite + React")
        );
        let drv = HttpDriver;
        let get_req = ActionRequest {
            uri: "http://127.0.0.1:8000".into(),
            action: "GET /users".into(),
            payload: String::new(),
        };
        assert_eq!(drv.classify_safety(&get_req), SafetyTier::Read);

        let post_req = ActionRequest {
            uri: "http://127.0.0.1:8000".into(),
            action: "POST /users".into(),
            payload: r#"{"name":"ada"}"#.into(),
        };
        assert_eq!(drv.classify_safety(&post_req), SafetyTier::Mutate);

        let del_req = ActionRequest {
            uri: "http://127.0.0.1:8000".into(),
            action: "DELETE /users/1".into(),
            payload: String::new(),
        };
        assert_eq!(drv.classify_safety(&del_req), SafetyTier::Destructive);
    }
}

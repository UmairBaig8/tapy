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

        // Probe root / health if no OpenAPI spec was found.
        if details.is_empty() {
            for probe in ["/health", "/"] {
                if let Ok((status, body)) = curl_request("GET", &format!("{base}{probe}"), "") {
                    details.push_str(&format!(
                        "GET {probe} -> HTTP {status}\n{}\n",
                        truncate(&body, 600)
                    ));
                    if (200..300).contains(&status) {
                        break;
                    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_methods_and_classifies_safety() {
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

use std::process::Command;

use crate::drivers::cli::tokenize_args;
use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Zero-dependency Tailscale mesh network driver (`tailscale://[peer]`).
pub struct TailscaleDriver;

impl TargetDriver for TailscaleDriver {
    fn name(&self) -> &'static str {
        "tailscale"
    }

    fn scheme_hint(&self) -> &str {
        "tailscale://"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("tailscale://") || uri.starts_with("ts://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let peer = extract_peer(uri);
        let status = run_tailscale(&["status"])?;
        let ip = run_tailscale(&["ip", "-4"]).unwrap_or_default();
        let details = if let Some(p) = &peer {
            let ping = run_tailscale(&["ping", "-c", "1", p]).unwrap_or_default();
            format!("Local IP: {}\nPeer: {p}\nPing: {}\n\n--- Status ---\n{status}", ip.trim(), ping.trim())
        } else {
            format!("Local IP: {}\n\n--- Tailnet Status ---\n{status}", ip.trim())
        };

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary: match peer {
                Some(p) => format!("Tailscale peer '{p}'"),
                None => format!("Tailscale mesh (IP: {})", ip.trim()),
            },
            capabilities: vec![
                "status / peers / ip / netcheck / ping <peer> / whois <ip> / version (read)".into(),
                "up / set / exit-node <peer> (mutate)".into(),
                "down / logout / funnel (destructive)".into(),
            ],
            details: truncate(&details, 3000),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        classify_tailscale_action(&req.action, &req.payload)
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let tier = self.classify_safety(req);
        let act = req.action.trim().to_ascii_lowercase();
        let peer_from_uri = extract_peer(&req.uri);
        let extra = tokenize_args(&req.payload);

        let args: Vec<String> = match act.as_str() {
            "" | "status" | "peers" => vec!["status".into()],
            "ip" => vec!["ip".into()],
            "netcheck" => vec!["netcheck".into()],
            "version" => vec!["version".into()],
            "ping" => {
                let target = extra
                    .first()
                    .cloned()
                    .or(peer_from_uri)
                    .ok_or_else(|| "Provide a Tailscale peer or IP to ping".to_string())?;
                vec!["ping".into(), "-c".into(), "3".into(), target]
            }
            "whois" => {
                let target = extra
                    .first()
                    .cloned()
                    .or(peer_from_uri)
                    .ok_or_else(|| "Provide a Tailscale IP for whois".to_string())?;
                vec!["whois".into(), target]
            }
            "exit-node" | "exit_node" => {
                let node = extra
                    .first()
                    .cloned()
                    .or(peer_from_uri)
                    .unwrap_or_default();
                vec!["set".into(), format!("--exit-node={node}")]
            }
            other => {
                let mut v = vec![other.to_string()];
                v.extend(extra);
                v
            }
        };

        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let output = run_tailscale(&refs)?;
        Ok(ActionResult {
            ok: true,
            tier,
            output: truncate(&output, 4000),
        })
    }
}

pub fn extract_peer(uri: &str) -> Option<String> {
    let rest = uri
        .strip_prefix("tailscale://")
        .or_else(|| uri.strip_prefix("ts://"))
        .unwrap_or(uri)
        .trim()
        .trim_matches('/');
    if rest.is_empty() || rest.eq_ignore_ascii_case("status") || rest.eq_ignore_ascii_case("local") {
        None
    } else {
        Some(rest.to_string())
    }
}

pub fn classify_tailscale_action(action: &str, payload: &str) -> SafetyTier {
    let act = action.trim().to_ascii_lowercase();
    let low_pay = payload.to_ascii_lowercase();
    if matches!(act.as_str(), "down" | "logout" | "funnel" | "serve")
        || low_pay.contains("--reset")
        || low_pay.contains("logout")
    {
        return SafetyTier::Destructive;
    }
    if matches!(
        act.as_str(),
        "" | "status" | "peers" | "ip" | "netcheck" | "ping" | "whois" | "version" | "dns"
    ) {
        return SafetyTier::Read;
    }
    SafetyTier::Mutate
}

fn run_tailscale(args: &[&str]) -> Result<String, String> {
    let out = Command::new("tailscale")
        .args(args)
        .output()
        .map_err(|e| format!("failed running `tailscale` CLI: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("tailscale {} failed", args.join(" "))
        } else {
            stderr
        });
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(if text.is_empty() { "(ok)".to_string() } else { text })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tailscale_uris_and_classifies_safety() {
        assert_eq!(extract_peer("tailscale://"), None);
        assert_eq!(extract_peer("tailscale://prod-box"), Some("prod-box".into()));
        assert_eq!(extract_peer("ts://mac-mini"), Some("mac-mini".into()));

        assert_eq!(classify_tailscale_action("status", ""), SafetyTier::Read);
        assert_eq!(classify_tailscale_action("ping", "prod-box"), SafetyTier::Read);
        assert_eq!(classify_tailscale_action("up", ""), SafetyTier::Mutate);
        assert_eq!(classify_tailscale_action("exit-node", "us-east"), SafetyTier::Mutate);
        assert_eq!(classify_tailscale_action("down", ""), SafetyTier::Destructive);
        assert_eq!(classify_tailscale_action("logout", ""), SafetyTier::Destructive);
        assert_eq!(classify_tailscale_action("funnel", "443"), SafetyTier::Destructive);
    }
}

use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Zero-dependency Network, DNS, TLS certificate, latency, and LAN driver (`net://[host[:port]]`).
/// All actions are Read-tier observation — safe for automatic runs and `tapy watch`.
pub struct NetDriver;

impl TargetDriver for NetDriver {
    fn name(&self) -> &'static str {
        "net"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("net://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let parsed = parse_net_uri(uri);
        if let Some(host) = parsed.host {
            let port = parsed.port.unwrap_or(443);
            let dns = resolve_dns(&host).unwrap_or_else(|e| format!("DNS error: {e}"));
            let tcp = probe_tcp(&host, port).unwrap_or_else(|e| format!("TCP error: {e}"));
            let cert = if port == 443 {
                inspect_tls_cert(&host, port).unwrap_or_default()
            } else {
                String::new()
            };
            let mut details = format!("DNS:\n{dns}\n\nTCP ({host}:{port}):\n{tcp}\n");
            if !cert.is_empty() {
                details.push_str(&format!("\nTLS Certificate:\n{cert}\n"));
            }
            Ok(TargetIntrospection {
                uri: uri.to_string(),
                driver: self.name(),
                summary: format!("Network host {host}:{port}"),
                capabilities: vec![
                    "dns | tcp [port] | cert [port] | ping | headers | lan | ip (read)".into(),
                ],
                details: truncate(&details, 3000),
            })
        } else {
            let ips = local_ip_summary();
            let lan = list_lan_neighbors().unwrap_or_default();
            let details = format!("--- Local Interfaces ---\n{ips}\n\n--- LAN Neighbors (ARP) ---\n{lan}");
            Ok(TargetIntrospection {
                uri: uri.to_string(),
                driver: self.name(),
                summary: "Local network interfaces & LAN neighbors".into(),
                capabilities: vec![
                    "ip | lan | dns <host> | tcp <host[:port]> | cert <host[:port]> | ping <host> | headers <host> (read)"
                        .into(),
                ],
                details: truncate(&details, 3000),
            })
        }
    }

    fn classify_safety(&self, _req: &ActionRequest) -> SafetyTier {
        SafetyTier::Read
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let parsed = parse_net_uri(&req.uri);
        let action = req.action.trim().to_ascii_lowercase();
        let payload = req.payload.trim();

        let output = match action.as_str() {
            "ip" | "interfaces" => local_ip_summary(),
            "lan" | "arp" => list_lan_neighbors()?,
            "dns" => {
                let host = resolve_host(&parsed, payload)?;
                resolve_dns(&host)?
            }
            "tcp" => {
                let (host, port) = resolve_host_port(&parsed, payload, 443)?;
                probe_tcp(&host, port)?
            }
            "cert" | "tls" | "ssl" => {
                let (host, port) = resolve_host_port(&parsed, payload, 443)?;
                inspect_tls_cert(&host, port)?
            }
            "ping" => {
                let host = resolve_host(&parsed, payload)?;
                run_ping(&host)?
            }
            "headers" => {
                let host = resolve_host(&parsed, payload)?;
                let url = if host.starts_with("http://") || host.starts_with("https://") {
                    host
                } else {
                    format!("https://{host}")
                };
                run_curl_headers(&url)?
            }
            other => {
                return Err(format!(
                    "Unsupported net action '{other}'. Use dns, tcp, cert, ping, headers, lan, or ip."
                ));
            }
        };

        Ok(ActionResult {
            ok: true,
            tier: SafetyTier::Read,
            output: truncate(&output, 4000),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedNetUri {
    pub host: Option<String>,
    pub port: Option<u16>,
}

pub fn parse_net_uri(uri: &str) -> ParsedNetUri {
    let rest = uri
        .strip_prefix("net://")
        .unwrap_or("")
        .trim_matches('/');
    let authority = rest.split('/').next().unwrap_or("").trim();
    if authority.is_empty() || authority.eq_ignore_ascii_case("lan") || authority.eq_ignore_ascii_case("local") {
        return ParsedNetUri {
            host: None,
            port: None,
        };
    }
    if let Some((h, p_str)) = authority.rsplit_once(':') {
        if let Ok(port) = p_str.parse::<u16>() {
            return ParsedNetUri {
                host: Some(h.to_string()),
                port: Some(port),
            };
        }
    }
    ParsedNetUri {
        host: Some(authority.to_string()),
        port: None,
    }
}

fn resolve_host(parsed: &ParsedNetUri, payload: &str) -> Result<String, String> {
    if let Some(ref h) = parsed.host {
        return Ok(h.clone());
    }
    let first = payload.split_whitespace().next().unwrap_or("").trim();
    if first.is_empty() {
        return Err("Specify a host in URI (`net://example.com`) or payload.".into());
    }
    Ok(first.split(':').next().unwrap_or(first).to_string())
}

fn resolve_host_port(
    parsed: &ParsedNetUri,
    payload: &str,
    default_port: u16,
) -> Result<(String, u16), String> {
    if let Some(ref h) = parsed.host {
        let port = payload
            .parse::<u16>()
            .ok()
            .or(parsed.port)
            .unwrap_or(default_port);
        return Ok((h.clone(), port));
    }
    let first = payload.split_whitespace().next().unwrap_or("").trim();
    if first.is_empty() {
        return Err("Specify host[:port] in URI (`net://host:443`) or payload.".into());
    }
    if let Some((h, p)) = first.rsplit_once(':') {
        let port = p.parse::<u16>().unwrap_or(default_port);
        Ok((h.to_string(), port))
    } else {
        Ok((first.to_string(), default_port))
    }
}

fn resolve_dns(host: &str) -> Result<String, String> {
    let addrs: Vec<String> = (host, 0)
        .to_socket_addrs()
        .map_err(|e| format!("DNS lookup failed for '{host}': {e}"))?
        .map(|sa| sa.ip().to_string())
        .collect();
    let mut unique = Vec::new();
    for ip in addrs {
        if !unique.contains(&ip) {
            unique.push(ip);
        }
    }
    if unique.is_empty() {
        Ok(format!("No IP addresses resolved for {host}"))
    } else {
        Ok(format!("{host} -> {}", unique.join(", ")))
    }
}

pub fn probe_tcp(host: &str, port: u16) -> Result<String, String> {
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("Failed resolving {host}:{port}: {e}"))?
        .next()
        .ok_or_else(|| format!("No socket address resolved for {host}:{port}"))?;
    let started = Instant::now();
    TcpStream::connect_timeout(&addr, Duration::from_secs(4))
        .map_err(|e| format!("TCP connect to {host}:{port} ({addr}) failed: {e}"))?;
    let ms = started.elapsed().as_secs_f64() * 1000.0;
    Ok(format!("OPEN {host}:{port} ({addr}) · handshake {:.1}ms", ms))
}

fn inspect_tls_cert(host: &str, port: u16) -> Result<String, String> {
    let connect_arg = format!("{host}:{port}");
    let s_client = Command::new("openssl")
        .args([
            "s_client",
            "-servername",
            host,
            "-connect",
            &connect_arg,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed spawning openssl: {e}"))?;
    let sc_out = s_client
        .wait_with_output()
        .map_err(|e| format!("openssl s_client wait failed: {e}"))?;
    if sc_out.stdout.is_empty() {
        return Err(format!("No TLS certificate received from {connect_arg}"));
    }

    let mut x509 = Command::new("openssl")
        .args(["x509", "-noout", "-subject", "-issuer", "-dates"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning openssl x509: {e}"))?;
    if let Some(mut stdin) = x509.stdin.take() {
        let _ = stdin.write_all(&sc_out.stdout);
    }
    let x_out = x509
        .wait_with_output()
        .map_err(|e| format!("openssl x509 wait failed: {e}"))?;
    let stdout = String::from_utf8_lossy(&x_out.stdout).trim().to_string();
    if stdout.is_empty() {
        return Err(format!(
            "Could not parse TLS certificate from {connect_arg}: {}",
            String::from_utf8_lossy(&x_out.stderr).trim()
        ));
    }
    Ok(stdout)
}

fn run_ping(host: &str) -> Result<String, String> {
    let out = Command::new("ping")
        .args(["-c", "3", "-W", "2000", host])
        .output()
        .map_err(|e| format!("failed running ping: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() && stdout.is_empty() {
        return Err(if stderr.is_empty() {
            format!("ping failed for {host}")
        } else {
            stderr
        });
    }
    Ok(stdout)
}

fn run_curl_headers(url: &str) -> Result<String, String> {
    let out = Command::new("curl")
        .args(["-sSI", "--max-time", "8", url])
        .output()
        .map_err(|e| format!("failed running curl: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn list_lan_neighbors() -> Result<String, String> {
    let out = Command::new("arp")
        .arg("-a")
        .output()
        .map_err(|e| format!("failed running arp: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(if text.is_empty() {
        "(no ARP entries)".into()
    } else {
        text
    })
}

fn local_ip_summary() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("ifconfig").output() {
            let mut lines = Vec::new();
            let mut cur_iface = String::new();
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if !line.starts_with('\t') && !line.starts_with(' ') {
                    if let Some((name, _)) = line.split_once(':') {
                        cur_iface = name.to_string();
                    }
                } else if line.contains("inet ") && !line.contains("127.0.0.1") {
                    lines.push(format!("{cur_iface}: {}", line.trim()));
                }
            }
            if !lines.is_empty() {
                return lines.join("\n");
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Ok(out) = Command::new("ip").args(["-brief", "addr"]).output() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "127.0.0.1 (loopback)".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_net_uris_hosts_and_read_safety() {
        assert_eq!(
            parse_net_uri("net://"),
            ParsedNetUri {
                host: None,
                port: None
            }
        );
        let parsed = parse_net_uri("net://github.com:443");
        assert_eq!(
            parsed,
            ParsedNetUri {
                host: Some("github.com".into()),
                port: Some(443)
            }
        );
        assert_eq!(
            resolve_host_port(&parsed, "", 80).unwrap(),
            ("github.com".into(), 443)
        );
        assert_eq!(
            resolve_host_port(&parse_net_uri("net://"), "example.com:8443", 443).unwrap(),
            ("example.com".into(), 8443)
        );

        let drv = NetDriver;
        let req = ActionRequest {
            uri: "net://github.com:443".into(),
            action: "cert".into(),
            payload: String::new(),
        };
        assert_eq!(drv.classify_safety(&req), SafetyTier::Read);
    }
}

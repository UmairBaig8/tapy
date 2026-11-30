use std::process::Command;

use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Zero-dependency process & port driver (`proc://`, `proc://port:3000`, `proc://<pid|name>`).
/// Works identically across macOS and Linux using pure-Rust `ps` parsing + `lsof`/`ss` port inspection.
pub struct ProcDriver;

impl TargetDriver for ProcDriver {
    fn name(&self) -> &'static str {
        "proc"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("proc://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let target = parse_proc_target(uri);
        match target {
            ProcTarget::Port(port) => {
                let details = inspect_port(port)?;
                Ok(TargetIntrospection {
                    uri: uri.to_string(),
                    driver: self.name(),
                    summary: format!("Processes using port {port}"),
                    capabilities: vec![
                        "port <N> | ports | top | mem | find <name> | info <pid> (read)".into(),
                        "term <pid> | reload <pid> (mutate) | kill <pid> (destructive)".into(),
                    ],
                    details: truncate(&details, 2800),
                })
            }
            ProcTarget::Query(q) => {
                let procs = list_processes()?;
                let matched: Vec<&ProcEntry> = if let Ok(pid) = q.parse::<u32>() {
                    procs.iter().filter(|p| p.pid == pid).collect()
                } else {
                    let ql = q.to_ascii_lowercase();
                    procs
                        .iter()
                        .filter(|p| p.command.to_ascii_lowercase().contains(&ql))
                        .take(25)
                        .collect()
                };
                let details = format_proc_table(&matched);
                Ok(TargetIntrospection {
                    uri: uri.to_string(),
                    driver: self.name(),
                    summary: format!("Processes matching '{q}' ({} found)", matched.len()),
                    capabilities: vec![
                        "find <name> | info <pid> | port <N> | ports | top | mem (read)".into(),
                        "term <pid> | reload <pid> (mutate) | kill <pid> (destructive)".into(),
                    ],
                    details: truncate(&details, 2800),
                })
            }
            ProcTarget::Top => {
                let mut procs = list_processes()?;
                procs.sort_by(|a, b| b.cpu.total_cmp(&a.cpu));
                let top_cpu: Vec<&ProcEntry> = procs.iter().take(12).collect();
                let mut by_mem = procs.clone();
                by_mem.sort_by(|a, b| b.rss_kb.cmp(&a.rss_kb));
                let top_mem: Vec<&ProcEntry> = by_mem.iter().take(8).collect();
                let details = format!(
                    "--- Top CPU ---\n{}\n\n--- Top Memory ---\n{}",
                    format_proc_table(&top_cpu),
                    format_proc_table(&top_mem)
                );
                Ok(TargetIntrospection {
                    uri: uri.to_string(),
                    driver: self.name(),
                    summary: format!("Local processes ({} total running)", procs.len()),
                    capabilities: vec![
                        "top | cpu | mem | find <name> | port <N> | ports | info <pid> (read)"
                            .into(),
                        "term <pid> | reload <pid> (mutate) | kill <pid> (destructive)".into(),
                    ],
                    details: truncate(&details, 3200),
                })
            }
        }
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        classify_proc_action(&req.action)
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let target = parse_proc_target(&req.uri);
        let action = req.action.trim().to_ascii_lowercase();
        let tier = classify_proc_action(&action);
        let payload = req.payload.trim();

        let output = match action.as_str() {
            "top" | "cpu" => {
                let mut procs = list_processes()?;
                procs.sort_by(|a, b| b.cpu.total_cmp(&a.cpu));
                let lim: usize = payload.parse().unwrap_or(20).clamp(1, 60);
                let slice: Vec<&ProcEntry> = procs.iter().take(lim).collect();
                format_proc_table(&slice)
            }
            "mem" | "memory" => {
                let mut procs = list_processes()?;
                procs.sort_by(|a, b| b.rss_kb.cmp(&a.rss_kb));
                let lim: usize = payload.parse().unwrap_or(20).clamp(1, 60);
                let slice: Vec<&ProcEntry> = procs.iter().take(lim).collect();
                format_proc_table(&slice)
            }
            "find" | "search" | "list" => {
                let q = if !payload.is_empty() {
                    payload.to_string()
                } else if let ProcTarget::Query(q) = target {
                    q
                } else {
                    String::new()
                };
                let procs = list_processes()?;
                let ql = q.to_ascii_lowercase();
                let matched: Vec<&ProcEntry> = procs
                    .iter()
                    .filter(|p| ql.is_empty() || p.command.to_ascii_lowercase().contains(&ql))
                    .take(30)
                    .collect();
                format_proc_table(&matched)
            }
            "port" => {
                let port_num: u16 = if !payload.is_empty() {
                    payload
                        .parse()
                        .map_err(|_| format!("Invalid port number '{payload}'"))?
                } else if let ProcTarget::Port(p) = target {
                    p
                } else {
                    return Err("proc port requires a port number (e.g. payload='3000' or uri='proc://port:3000')".into());
                };
                inspect_port(port_num)?
            }
            "ports" => list_listening_ports()?,
            "info" => {
                let pid = resolve_pid(target, payload)?;
                let procs = list_processes()?;
                let found: Vec<&ProcEntry> = procs.iter().filter(|p| p.pid == pid).collect();
                if found.is_empty() {
                    return Err(format!("No running process with PID {pid}"));
                }
                format_proc_table(&found)
            }
            "term" | "stop" => {
                let pid = resolve_pid(target, payload)?;
                send_signal(pid, "-TERM")?
            }
            "reload" | "hup" => {
                let pid = resolve_pid(target, payload)?;
                send_signal(pid, "-HUP")?
            }
            "kill" | "kill9" => {
                let pid = resolve_pid(target, payload)?;
                send_signal(pid, "-KILL")?
            }
            other => {
                return Err(format!(
                    "Unsupported proc action '{other}'. Use top, cpu, mem, find, port, ports, info, term, reload, or kill."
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcTarget {
    Top,
    Port(u16),
    Query(String),
}

pub fn parse_proc_target(uri: &str) -> ProcTarget {
    let rest = uri.strip_prefix("proc://").unwrap_or("").trim_matches('/');
    if rest.is_empty() || rest.eq_ignore_ascii_case("top") || rest.eq_ignore_ascii_case("local") {
        return ProcTarget::Top;
    }
    if let Some(p_str) = rest
        .strip_prefix("port:")
        .or_else(|| rest.strip_prefix("port/"))
    {
        if let Ok(port) = p_str.trim().parse::<u16>() {
            return ProcTarget::Port(port);
        }
    }
    ProcTarget::Query(rest.to_string())
}

pub fn classify_proc_action(action: &str) -> SafetyTier {
    match action.trim().to_ascii_lowercase().as_str() {
        "top" | "cpu" | "mem" | "memory" | "find" | "search" | "list" | "port" | "ports"
        | "info" => SafetyTier::Read,
        "kill" | "kill9" => SafetyTier::Destructive,
        _ => SafetyTier::Mutate,
    }
}

#[derive(Debug, Clone)]
pub struct ProcEntry {
    pub pid: u32,
    pub cpu: f32,
    pub mem: f32,
    pub rss_kb: u64,
    pub command: String,
}

pub fn parse_ps_lines(raw: &str) -> Vec<ProcEntry> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(pid) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let cpu = parts.next().and_then(|s| s.parse::<f32>().ok()).unwrap_or(0.0);
        let mem = parts.next().and_then(|s| s.parse::<f32>().ok()).unwrap_or(0.0);
        let rss_kb = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        let cmd: String = parts.collect::<Vec<_>>().join(" ");
        if cmd.is_empty() {
            continue;
        }
        out.push(ProcEntry {
            pid,
            cpu,
            mem,
            rss_kb,
            command: cmd,
        });
    }
    out
}

fn list_processes() -> Result<Vec<ProcEntry>, String> {
    let out = Command::new("ps")
        .args(["-eo", "pid=,pcpu=,pmem=,rss=,args="])
        .output()
        .map_err(|e| format!("failed running ps: {e}"))?;
    if !out.status.success() {
        return Err(format!("ps exited with {}", out.status));
    }
    Ok(parse_ps_lines(&String::from_utf8_lossy(&out.stdout)))
}

fn format_proc_table(procs: &[&ProcEntry]) -> String {
    if procs.is_empty() {
        return "(no matching processes)".to_string();
    }
    let mut out = String::from("PID      %CPU   %MEM    RAM_MB  COMMAND\n");
    for p in procs {
        let ram_mb = (p.rss_kb as f64) / 1024.0;
        let cmd_short: String = p.command.chars().take(78).collect();
        out.push_str(&format!(
            "{:<7} {:>5.1}% {:>5.1}% {:>8.1}  {}\n",
            p.pid, p.cpu, p.mem, ram_mb, cmd_short
        ));
    }
    out
}

fn inspect_port(port: u16) -> Result<String, String> {
    if let Ok(out) = Command::new("lsof")
        .args(["-nP", &format!("-i:{port}")])
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !stdout.is_empty() {
            return Ok(stdout);
        }
    }
    #[cfg(not(target_os = "macos"))]
    if let Ok(out) = Command::new("ss").args(["-tulpn"]).output() {
        let needle = format!(":{port}");
        let text = String::from_utf8_lossy(&out.stdout);
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains(&needle))
            .collect();
        if !lines.is_empty() {
            return Ok(lines.join("\n"));
        }
    }
    Ok(format!("(no active process found bound to port {port})"))
}

fn list_listening_ports() -> Result<String, String> {
    if let Ok(out) = Command::new("lsof")
        .args(["-nP", "-iTCP", "-sTCP:LISTEN"])
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !stdout.is_empty() {
            return Ok(stdout);
        }
    }
    #[cfg(not(target_os = "macos"))]
    if let Ok(out) = Command::new("ss").args(["-tlnp"]).output() {
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !stdout.is_empty() {
            return Ok(stdout);
        }
    }
    Ok("(no listening TCP sockets detected or insufficient permissions)".to_string())
}

pub fn validate_target_pid(pid: u32) -> Result<u32, String> {
    if pid <= 1 {
        return Err(format!("Refusing to signal protected system PID {pid}"));
    }
    if pid == std::process::id() {
        return Err("Refusing to signal tapy's own PID".into());
    }
    Ok(pid)
}

fn resolve_pid(target: ProcTarget, payload: &str) -> Result<u32, String> {
    let raw = if !payload.is_empty() {
        payload
    } else if let ProcTarget::Query(ref q) = target {
        q.as_str()
    } else {
        return Err("Specify a numeric PID in payload or URI (`proc://<pid>`)".into());
    };
    let pid: u32 = raw
        .trim()
        .parse()
        .map_err(|_| format!("Invalid PID '{raw}' (expected positive integer)"))?;
    validate_target_pid(pid)
}

fn send_signal(pid: u32, sig: &str) -> Result<String, String> {
    let out = Command::new("kill")
        .args([sig, &pid.to_string()])
        .output()
        .map_err(|e| format!("failed invoking kill: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("kill {sig} {pid} failed with {}", out.status)
        } else {
            stderr
        });
    }
    Ok(format!("Sent {sig} to PID {pid}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_targets_ps_output_and_enforces_pid_safety() {
        assert_eq!(parse_proc_target("proc://"), ProcTarget::Top);
        assert_eq!(parse_proc_target("proc://port:3000"), ProcTarget::Port(3000));
        assert_eq!(
            parse_proc_target("proc://postgres"),
            ProcTarget::Query("postgres".into())
        );

        let sample = "  123  42.5  3.1  512000 /usr/bin/node server.js\n  456   0.2  0.4   12000 sleep 60\n";
        let entries = parse_ps_lines(sample);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].pid, 123);
        assert_eq!(entries[0].rss_kb, 512000);

        assert!(validate_target_pid(1).is_err());
        assert!(validate_target_pid(0).is_err());
        assert_eq!(classify_proc_action("top"), SafetyTier::Read);
        assert_eq!(classify_proc_action("port"), SafetyTier::Read);
        assert_eq!(classify_proc_action("term"), SafetyTier::Mutate);
        assert_eq!(classify_proc_action("kill"), SafetyTier::Destructive);
    }
}

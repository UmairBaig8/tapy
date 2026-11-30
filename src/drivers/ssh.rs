use std::process::Command;

use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Zero-dependency SSH remote server driver (`ssh://[user@]host[:port]`).
/// Uses your existing `~/.ssh/config` keys with `BatchMode=yes` (never hangs on password prompts)
/// and strict 3-tier safety gating on remote shell commands.
pub struct SshDriver;

impl TargetDriver for SshDriver {
    fn name(&self) -> &'static str {
        "ssh"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("ssh://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let target = parse_ssh_uri(uri)?;
        let cmd = "echo \"Host: $(hostname)\"; echo \"OS: $(uname -srm)\"; echo \"Uptime: $(uptime)\"; echo \"Disk:\"; df -h / | tail -n 1";
        let out = run_ssh(&target, cmd)?;
        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary: format!("Remote SSH host {}", target.display_target()),
            capabilities: vec![
                "status | disk | mem | ps | services | logs [unit] | tail <path> (read)".into(),
                "run <cmd> (read/mutate/destructive classified by command)".into(),
                "restart_service <unit> (mutate) | reboot (destructive)".into(),
            ],
            details: truncate(&out, 3000),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        classify_ssh_action(&req.action, &req.payload)
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let target = parse_ssh_uri(&req.uri)?;
        let action = req.action.trim().to_ascii_lowercase();
        let tier = classify_ssh_action(&action, &req.payload);
        let payload = req.payload.trim();

        let remote_cmd = match action.as_str() {
            "status" | "info" => {
                "hostname; uptime; df -h /; (free -h 2>/dev/null || vm_stat | head -n 5)".to_string()
            }
            "disk" | "df" => "df -h".to_string(),
            "mem" | "memory" => "free -h 2>/dev/null || vm_stat".to_string(),
            "ps" | "top" => {
                "(ps aux --sort=-%cpu 2>/dev/null || ps aux) | head -n 22".to_string()
            }
            "services" => {
                "systemctl list-units --type=service --state=running --no-pager 2>/dev/null | head -n 35 || service --status-all 2>&1 | head -n 35".to_string()
            }
            "logs" => {
                if payload.is_empty() {
                    "journalctl -n 60 --no-pager 2>/dev/null || tail -n 60 /var/log/syslog 2>/dev/null || tail -n 60 /var/log/messages".to_string()
                } else {
                    let safe = shell_single_quote(payload);
                    format!("journalctl -u {safe} -n 60 --no-pager")
                }
            }
            "tail" | "read" | "cat" => {
                if payload.is_empty() {
                    return Err("ssh tail/read requires a remote file path payload".to_string());
                }
                let safe = shell_single_quote(payload);
                format!("tail -n 60 -- {safe}")
            }
            "ls" => {
                let path = if payload.is_empty() { "." } else { payload };
                format!("ls -la -- {}", shell_single_quote(path))
            }
            "restart_service" => {
                if payload.is_empty() {
                    return Err("restart_service requires a service unit name".to_string());
                }
                format!("systemctl restart {}", shell_single_quote(payload))
            }
            "reboot" => "sudo reboot".to_string(),
            "run" | "exec" => {
                if payload.is_empty() {
                    return Err("ssh run requires a command payload".to_string());
                }
                payload.to_string()
            }
            other => {
                return Err(format!(
                    "Unsupported ssh action '{other}'. Use status, disk, mem, ps, services, logs, tail, ls, run, restart_service, or reboot."
                ));
            }
        };

        let output = run_ssh(&target, &remote_cmd)?;
        Ok(ActionResult {
            ok: true,
            tier,
            output: truncate(&output, 4000),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTarget {
    pub host_spec: String,
    pub port: Option<u16>,
}

impl SshTarget {
    pub fn display_target(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{p}", self.host_spec),
            None => self.host_spec.clone(),
        }
    }
}

pub fn parse_ssh_uri(uri: &str) -> Result<SshTarget, String> {
    let rest = uri
        .strip_prefix("ssh://")
        .ok_or_else(|| format!("Invalid ssh URI: {uri}"))?
        .trim_matches('/');
    let authority = rest.split('/').next().unwrap_or("").trim();
    if authority.is_empty() {
        return Err("SSH URI must specify a host (e.g. ssh://user@host or ssh://prod)".into());
    }
    if let Some((left, port_str)) = authority.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return Ok(SshTarget {
                host_spec: left.to_string(),
                port: Some(port),
            });
        }
    }
    Ok(SshTarget {
        host_spec: authority.to_string(),
        port: None,
    })
}

pub fn classify_ssh_action(action: &str, payload: &str) -> SafetyTier {
    match action.trim().to_ascii_lowercase().as_str() {
        "status" | "info" | "disk" | "df" | "mem" | "memory" | "ps" | "top" | "services"
        | "logs" | "tail" | "read" | "cat" | "ls" => SafetyTier::Read,
        "reboot" => SafetyTier::Destructive,
        "restart_service" => SafetyTier::Mutate,
        "run" | "exec" => classify_remote_shell(payload),
        _ => SafetyTier::Mutate,
    }
}

pub fn classify_remote_shell(cmd: &str) -> SafetyTier {
    let low = cmd.trim().to_ascii_lowercase();
    if low.is_empty() {
        return SafetyTier::Mutate;
    }

    let destructive_patterns = [
        "rm ",
        "rm -",
        "mkfs",
        "dd ",
        "shutdown",
        "reboot",
        "poweroff",
        "kill -9",
        "killall",
        "chmod 777",
        "chown -r",
        "systemctl stop",
        "systemctl disable",
        "docker rm",
        "drop table",
        "drop database",
        "> /",
    ];
    if destructive_patterns.iter().any(|p| low.contains(p)) {
        return SafetyTier::Destructive;
    }

    // Any shell chaining, redirection, or subshell prevents auto-Read classification.
    let has_meta = [';', '&', '|', '>', '<', '`', '\n']
        .iter()
        .any(|c| cmd.contains(*c))
        || cmd.contains("$(");
    if has_meta {
        return SafetyTier::Mutate;
    }

    let first = low.split_whitespace().next().unwrap_or("");
    match first {
        "hostname" | "uptime" | "uname" | "whoami" | "id" | "date" | "df" | "du" | "free"
        | "ls" | "pwd" | "ps" | "cat" | "head" | "tail" | "wc" | "stat" | "journalctl"
        | "ss" | "netstat" | "ip" | "ifconfig" => SafetyTier::Read,
        _ => SafetyTier::Mutate,
    }
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn run_ssh(target: &SshTarget, remote_cmd: &str) -> Result<String, String> {
    let mut cmd = Command::new("ssh");
    cmd.args([
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=6",
        "-o",
        "StrictHostKeyChecking=accept-new",
    ]);
    if let Some(p) = target.port {
        cmd.args(["-p", &p.to_string()]);
    }
    cmd.arg(&target.host_spec).arg(remote_cmd);

    let out = cmd
        .output()
        .map_err(|e| format!("failed running ssh CLI ({e})"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        return Err(if stderr.is_empty() {
            format!("ssh exited with {}", out.status)
        } else {
            stderr
        });
    }
    Ok(if stdout.is_empty() {
        "(ok)".to_string()
    } else {
        stdout
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssh_uris_and_enforces_remote_command_safety() {
        let t = parse_ssh_uri("ssh://ubuntu@10.0.0.5:2222").unwrap();
        assert_eq!(t.host_spec, "ubuntu@10.0.0.5");
        assert_eq!(t.port, Some(2222));

        let alias = parse_ssh_uri("ssh://homelab-pi").unwrap();
        assert_eq!(alias.host_spec, "homelab-pi");
        assert_eq!(alias.port, None);

        assert_eq!(classify_remote_shell("df -h"), SafetyTier::Read);
        assert_eq!(classify_remote_shell("df -h; touch /tmp/x"), SafetyTier::Mutate);
        assert_eq!(classify_remote_shell("rm -rf /var/log/*"), SafetyTier::Destructive);
        assert_eq!(classify_remote_shell("sudo reboot"), SafetyTier::Destructive);
    }
}

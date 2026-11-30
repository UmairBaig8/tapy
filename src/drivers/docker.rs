use std::process::Command;

use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Zero-dependency Docker container driver (`docker://` or `docker://<container>`).
/// Inspects containers, tails logs, redacts secret env vars, and gates lifecycle mutations.
pub struct DockerDriver;

impl TargetDriver for DockerDriver {
    fn name(&self) -> &'static str {
        "docker"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("docker://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let container = extract_container(uri);
        if let Some(name) = container {
            let fmt = "Name: {{.Name}}\nImage: {{.Config.Image}}\nStatus: {{.State.Status}}\nStarted: {{.State.StartedAt}}";
            let info = run_docker(&["inspect", "--format", fmt, &name])?;
            let logs = run_docker(&["logs", "--tail", "25", &name]).unwrap_or_default();
            let details = format!("{info}\n\n--- Recent Logs (25 lines) ---\n{logs}");
            Ok(TargetIntrospection {
                uri: uri.to_string(),
                driver: self.name(),
                summary: format!("Docker container '{name}'"),
                capabilities: vec![
                    "logs [tail_lines] | stats | env | top | inspect (read)".into(),
                    "start | stop | restart | exec <cmd> (mutate)".into(),
                    "rm | kill (destructive)".into(),
                ],
                details: truncate(&details, 3200),
            })
        } else {
            let ps = run_docker(&[
                "ps",
                "-a",
                "--format",
                "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}",
            ])?;
            Ok(TargetIntrospection {
                uri: uri.to_string(),
                driver: self.name(),
                summary: "Local Docker daemon & containers".to_string(),
                capabilities: vec![
                    "ps [all] | images | stats | logs <container> [tail] | env <container> (read)"
                        .into(),
                    "start <c> | stop <c> | restart <c> | exec <c> <cmd> (mutate)".into(),
                    "rm <c> | kill <c> | prune (destructive)".into(),
                ],
                details: truncate(&ps, 3200),
            })
        }
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        classify_docker_action(&req.action, &req.payload)
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let action = req.action.trim().to_ascii_lowercase();
        let tier = classify_docker_action(&action, &req.payload);
        let uri_container = extract_container(&req.uri);
        let payload = req.payload.trim();

        let output = match action.as_str() {
            "ps" | "list" => {
                let mut args = vec!["ps"];
                if payload.eq_ignore_ascii_case("all") || payload == "-a" {
                    args.push("-a");
                }
                args.extend([
                    "--format",
                    "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}",
                ]);
                run_docker(&args)?
            }
            "images" => run_docker(&[
                "images",
                "--format",
                "table {{.Repository}}\t{{.Tag}}\t{{.Size}}",
            ])?,
            "stats" => {
                let mut args = vec![
                    "stats",
                    "--no-stream",
                    "--format",
                    "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.NetIO}}",
                ];
                if let Some(ref c) = uri_container {
                    args.push(c);
                } else if !payload.is_empty() {
                    args.push(payload);
                }
                run_docker(&args)?
            }
            "logs" => {
                let (container, tail) = resolve_container_and_arg(uri_container, payload, "60")?;
                let tail_n: usize = tail.trim_start_matches("--tail").trim().parse().unwrap_or(60).clamp(1, 500);
                let tail_s = tail_n.to_string();
                run_docker(&["logs", "--tail", &tail_s, &container])?
            }
            "env" => {
                let (container, _) = resolve_container_and_arg(uri_container, payload, "")?;
                let raw = run_docker(&[
                    "inspect",
                    "--format",
                    "{{range .Config.Env}}{{println .}}{{end}}",
                    &container,
                ])?;
                redact_env_lines(&raw)
            }
            "inspect" => {
                let (container, _) = resolve_container_and_arg(uri_container, payload, "")?;
                let fmt = "Name={{.Name}} Image={{.Config.Image}} Status={{.State.Status}} IP={{.NetworkSettings.IPAddress}} Ports={{.NetworkSettings.Ports}}";
                run_docker(&["inspect", "--format", fmt, &container])?
            }
            "top" => {
                let (container, _) = resolve_container_and_arg(uri_container, payload, "")?;
                run_docker(&["top", &container])?
            }
            "start" | "stop" | "restart" | "pause" | "unpause" | "kill" => {
                let (container, _) = resolve_container_and_arg(uri_container, payload, "")?;
                run_docker(&[&action, &container])?
            }
            "rm" | "remove" => {
                let (container, _) = resolve_container_and_arg(uri_container, payload, "")?;
                run_docker(&["rm", "-f", &container])?
            }
            "exec" => {
                let (container, cmd) = resolve_container_and_arg(uri_container, payload, "")?;
                if cmd.is_empty() {
                    return Err("docker exec requires a command payload".to_string());
                }
                run_docker(&["exec", &container, "sh", "-c", &cmd])?
            }
            "prune" => run_docker(&["container", "prune", "-f"])?,
            other => {
                return Err(format!(
                    "Unsupported docker action '{other}'. Use ps, images, stats, logs, env, inspect, top, start, stop, restart, exec, rm, kill, or prune."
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

pub fn extract_container(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("docker://")?.trim_matches('/');
    if rest.is_empty() || rest.eq_ignore_ascii_case("local") || rest.eq_ignore_ascii_case("ps") {
        None
    } else {
        Some(rest.split('/').next().unwrap_or(rest).to_string())
    }
}

fn resolve_container_and_arg(
    uri_container: Option<String>,
    payload: &str,
    default_arg: &str,
) -> Result<(String, String), String> {
    if let Some(c) = uri_container {
        let arg = if payload.is_empty() {
            default_arg.to_string()
        } else {
            payload.to_string()
        };
        return Ok((c, arg));
    }
    let mut parts = payload.splitn(2, char::is_whitespace);
    let container = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Specify a container in URI (`docker://<name>`) or payload.".to_string())?
        .to_string();
    let rest = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_arg)
        .to_string();
    Ok((container, rest))
}

pub fn classify_docker_action(action: &str, payload: &str) -> SafetyTier {
    match action.trim().to_ascii_lowercase().as_str() {
        "ps" | "list" | "logs" | "stats" | "inspect" | "env" | "top" | "images" => SafetyTier::Read,
        "rm" | "remove" | "kill" | "prune" | "rmi" | "down" => SafetyTier::Destructive,
        "exec" => {
            let low = payload.to_ascii_lowercase();
            if low.contains("rm ")
                || low.contains("rm -")
                || low.contains("drop ")
                || low.contains("mkfs")
                || low.contains("kill ")
            {
                SafetyTier::Destructive
            } else {
                SafetyTier::Mutate
            }
        }
        _ => SafetyTier::Mutate,
    }
}

pub fn redact_env_lines(raw: &str) -> String {
    let mut out = String::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let ku = k.to_ascii_uppercase();
            if ku.contains("SECRET")
                || ku.contains("PASSWORD")
                || ku.contains("PASSWD")
                || ku.contains("TOKEN")
                || ku.contains("API_KEY")
                || ku.contains("PRIVATE_KEY")
                || ku.contains("DATABASE_URL")
            {
                out.push_str(&format!("{k}=***REDACTED***\n"));
            } else {
                out.push_str(&format!("{k}={v}\n"));
            }
        } else if !line.trim().is_empty() {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn run_docker(args: &[&str]) -> Result<String, String> {
    let out = Command::new("docker")
        .args(args)
        .output()
        .map_err(|e| format!("failed running docker CLI ({e}). Is Docker Desktop/OrbStack running?"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        return Err(if stderr.is_empty() {
            format!("docker exited with {}", out.status)
        } else {
            stderr
        });
    }
    Ok(if stdout.is_empty() {
        if stderr.is_empty() {
            "(ok)".to_string()
        } else {
            stderr
        }
    } else {
        stdout
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_uris_redacts_env_and_classifies_safety() {
        assert_eq!(extract_container("docker://"), None);
        assert_eq!(extract_container("docker://local"), None);
        assert_eq!(extract_container("docker://api-web").as_deref(), Some("api-web"));

        assert_eq!(classify_docker_action("logs", "50"), SafetyTier::Read);
        assert_eq!(classify_docker_action("restart", ""), SafetyTier::Mutate);
        assert_eq!(classify_docker_action("rm", ""), SafetyTier::Destructive);
        assert_eq!(classify_docker_action("exec", "rm -rf /tmp/x"), SafetyTier::Destructive);

        let redacted = redact_env_lines("NODE_ENV=production\nDB_PASSWORD=hunter2\nAPI_KEY=sk-123\n");
        assert!(redacted.contains("NODE_ENV=production"));
        assert!(redacted.contains("DB_PASSWORD=***REDACTED***"));
        assert!(redacted.contains("API_KEY=***REDACTED***"));
        assert!(!redacted.contains("hunter2"));
    }
}

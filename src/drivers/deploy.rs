use std::process::Command;

use crate::drivers::cli::tokenize_args;
use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Zero-dependency Edge & PaaS Deployment driver covering:
/// - Vercel (`vercel://[project]`) via `vercel` CLI
/// - Fly.io (`fly://[app]`) via `flyctl` / `fly` CLI
/// - Cloudflare Workers & Pages (`cf://[worker]`) via `wrangler` CLI
pub struct DeployDriver;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeployPlatform {
    Vercel,
    Fly,
    Cloudflare,
}

impl DeployPlatform {
    fn from_uri(uri: &str) -> Option<(Self, String)> {
        if let Some(rest) = uri.strip_prefix("vercel://") {
            Some((Self::Vercel, rest.trim().trim_matches('/').to_string()))
        } else if let Some(rest) = uri.strip_prefix("fly://") {
            Some((Self::Fly, rest.trim().trim_matches('/').to_string()))
        } else if let Some(rest) = uri
            .strip_prefix("cf://")
            .or_else(|| uri.strip_prefix("cloudflare://"))
        {
            Some((Self::Cloudflare, rest.trim().trim_matches('/').to_string()))
        } else {
            None
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Vercel => "Vercel",
            Self::Fly => "Fly.io",
            Self::Cloudflare => "Cloudflare (wrangler)",
        }
    }
}

impl TargetDriver for DeployDriver {
    fn name(&self) -> &'static str {
        "deploy"
    }

    fn scheme_hint(&self) -> &str {
        "vercel:// | fly:// | cf://"
    }

    fn can_handle(&self, uri: &str) -> bool {
        DeployPlatform::from_uri(uri).is_some()
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let (platform, target) =
            DeployPlatform::from_uri(uri).ok_or_else(|| format!("Invalid deploy URI: {uri}"))?;

        let details = match platform {
            DeployPlatform::Vercel => {
                let who = run_bin(&["vercel"], &["whoami"]).unwrap_or_default();
                let list = if target.is_empty() {
                    run_bin(&["vercel"], &["ls"])?
                } else {
                    run_bin(&["vercel"], &["ls", &target])?
                };
                format!("Account: {}\n\n--- Deployments ---\n{list}", who.trim())
            }
            DeployPlatform::Fly => {
                if target.is_empty() {
                    run_bin(&["flyctl", "fly"], &["apps", "list"])?
                } else {
                    run_bin(&["flyctl", "fly"], &["status", "-a", &target])?
                }
            }
            DeployPlatform::Cloudflare => {
                let who = run_bin(&["wrangler", "npx"], &["whoami"]).unwrap_or_default();
                let list = run_bin(&["wrangler"], &["deployments", "list"]).unwrap_or_default();
                format!("Account:\n{}\n\n--- Deployments ---\n{list}", who.trim())
            }
        };

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary: if target.is_empty() {
                format!("{} account & deployments", platform.label())
            } else {
                format!("{} target '{target}'", platform.label())
            },
            capabilities: vec![
                "status / ls / logs / whoami / env (read)".into(),
                "deploy / restart / scale / rollback (mutate)".into(),
                "destroy / rm / delete / remove (destructive)".into(),
            ],
            details: truncate(&details, 3000),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        classify_deploy_action(&req.action, &req.payload)
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let (platform, target) = DeployPlatform::from_uri(&req.uri)
            .ok_or_else(|| format!("Invalid deploy URI: {}", req.uri))?;
        let tier = self.classify_safety(req);
        let act = req.action.trim().to_ascii_lowercase();
        let extra = tokenize_args(&req.payload);

        let output = match platform {
            DeployPlatform::Vercel => {
                let mut args: Vec<String> = match act.as_str() {
                    "" | "ls" | "list" | "status" => {
                        let mut v = vec!["ls".into()];
                        if !target.is_empty() {
                            v.push(target);
                        }
                        v
                    }
                    "whoami" => vec!["whoami".into()],
                    "logs" => {
                        let mut v = vec!["logs".into()];
                        if let Some(first) = extra.first() {
                            v.push(first.clone());
                        } else if !target.is_empty() {
                            v.push(target);
                        }
                        v
                    }
                    "deploy" => vec!["deploy".into()],
                    other => vec![other.to_string()],
                };
                if act != "logs" {
                    args.extend(extra);
                }
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                run_bin(&["vercel"], &refs)?
            }
            DeployPlatform::Fly => {
                let mut args: Vec<String> = match act.as_str() {
                    "" | "status" => {
                        if target.is_empty() {
                            vec!["apps".into(), "list".into()]
                        } else {
                            vec!["status".into(), "-a".into(), target]
                        }
                    }
                    "ls" | "list" | "apps" => vec!["apps".into(), "list".into()],
                    "logs" => {
                        let mut v = vec!["logs".into(), "--no-tail".into()];
                        if !target.is_empty() {
                            v.extend(["-a".into(), target]);
                        }
                        v
                    }
                    "deploy" => {
                        let mut v = vec!["deploy".into()];
                        if !target.is_empty() {
                            v.extend(["-a".into(), target]);
                        }
                        v
                    }
                    other => {
                        let mut v = vec![other.to_string()];
                        if !target.is_empty() {
                            v.extend(["-a".into(), target]);
                        }
                        v
                    }
                };
                args.extend(extra);
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                run_bin(&["flyctl", "fly"], &refs)?
            }
            DeployPlatform::Cloudflare => {
                let mut args: Vec<String> = match act.as_str() {
                    "" | "status" | "ls" | "list" => vec!["deployments".into(), "list".into()],
                    "whoami" => vec!["whoami".into()],
                    "deploy" => vec!["deploy".into()],
                    "kv" => vec!["kv".into(), "namespace".into(), "list".into()],
                    "d1" => vec!["d1".into(), "list".into()],
                    other => vec![other.to_string()],
                };
                args.extend(extra);
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                run_bin(&["wrangler"], &refs)?
            }
        };

        Ok(ActionResult {
            ok: true,
            tier,
            output: truncate(&output, 4000),
        })
    }
}

pub fn classify_deploy_action(action: &str, payload: &str) -> SafetyTier {
    let act = action.trim().to_ascii_lowercase();
    let low_pay = payload.to_ascii_lowercase();
    if matches!(
        act.as_str(),
        "destroy" | "delete" | "rm" | "remove" | "purge" | "teardown"
    ) || low_pay.contains("--prod")
        || low_pay.contains("destroy")
        || low_pay.contains("delete")
    {
        return SafetyTier::Destructive;
    }
    if matches!(
        act.as_str(),
        "" | "status" | "ls" | "list" | "apps" | "logs" | "whoami" | "inspect" | "kv" | "d1"
    ) && !low_pay.contains("put")
        && !low_pay.contains("create")
        && !low_pay.contains("delete")
    {
        return SafetyTier::Read;
    }
    SafetyTier::Mutate
}

fn run_bin(candidates: &[&str], args: &[&str]) -> Result<String, String> {
    let mut last_err = String::new();
    for bin in candidates {
        match Command::new(bin).args(args).output() {
            Ok(out) => {
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    return Err(if stderr.is_empty() {
                        format!("{bin} {} failed", args.join(" "))
                    } else {
                        stderr
                    });
                }
                let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return Ok(if text.is_empty() { "(ok)".to_string() } else { text });
            }
            Err(e) => {
                last_err = format!("failed running `{bin}`: {e}");
            }
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_deploy_platforms_and_enforces_safety() {
        assert_eq!(
            DeployPlatform::from_uri("vercel://my-web"),
            Some((DeployPlatform::Vercel, "my-web".into()))
        );
        assert_eq!(
            DeployPlatform::from_uri("fly://api-prod"),
            Some((DeployPlatform::Fly, "api-prod".into()))
        );
        assert_eq!(
            DeployPlatform::from_uri("cf://edge-worker"),
            Some((DeployPlatform::Cloudflare, "edge-worker".into()))
        );

        assert_eq!(classify_deploy_action("status", ""), SafetyTier::Read);
        assert_eq!(classify_deploy_action("logs", ""), SafetyTier::Read);
        assert_eq!(classify_deploy_action("deploy", ""), SafetyTier::Mutate);
        assert_eq!(classify_deploy_action("deploy", "--prod"), SafetyTier::Destructive);
        assert_eq!(classify_deploy_action("destroy", "api-prod"), SafetyTier::Destructive);
        assert_eq!(classify_deploy_action("rm", "my-web"), SafetyTier::Destructive);
    }
}

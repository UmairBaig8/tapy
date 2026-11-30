use std::process::Command;

use crate::drivers::cli::tokenize_args;
use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Zero-dependency Kubernetes driver (`k8s://[namespace[/pod]]` or `kube://...`) backed by `kubectl`.
pub struct K8sDriver;

impl TargetDriver for K8sDriver {
    fn name(&self) -> &'static str {
        "k8s"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("k8s://") || uri.starts_with("kube://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let (ns, pod) = parse_k8s_uri(uri);
        let ctx = run_kubectl(&["config", "current-context"]).unwrap_or_else(|_| "unknown".into());

        if let Some(pod_name) = pod {
            let mut args = vec!["describe".to_string(), "pod".to_string(), pod_name.clone()];
            append_ns(&mut args, ns.as_deref());
            let desc = run_kubectl_vec(&args)?;
            Ok(TargetIntrospection {
                uri: uri.to_string(),
                driver: self.name(),
                summary: format!(
                    "Kubernetes pod '{pod_name}' (context: {ctx}, ns: {})",
                    ns.as_deref().unwrap_or("default")
                ),
                capabilities: vec![
                    "logs [tail] | describe | events (read)".into(),
                    "restart | scale | exec (mutate)".into(),
                    "delete (destructive)".into(),
                ],
                details: truncate(&desc, 3000),
            })
        } else {
            let mut pod_args = vec!["get".to_string(), "pods".to_string(), "-o".to_string(), "wide".to_string()];
            append_ns(&mut pod_args, ns.as_deref());
            let pods = run_kubectl_vec(&pod_args)?;

            let mut ev_args = vec![
                "get".to_string(),
                "events".to_string(),
                "--field-selector".to_string(),
                "type=Warning".to_string(),
                "--sort-by=.lastTimestamp".to_string(),
            ];
            append_ns(&mut ev_args, ns.as_deref());
            let events = run_kubectl_vec(&ev_args).unwrap_or_default();

            let mut details = format!("Context: {ctx}\n\n--- Pods ---\n{pods}\n");
            if !events.is_empty() && !events.contains("No resources found") {
                details.push_str(&format!("\n--- Warning Events ---\n{events}\n"));
            }

            Ok(TargetIntrospection {
                uri: uri.to_string(),
                driver: self.name(),
                summary: format!(
                    "Kubernetes cluster (context: {ctx}, ns: {})",
                    ns.as_deref().unwrap_or("current")
                ),
                capabilities: vec![
                    "pods | deployments | services | nodes | events | contexts | logs <pod> | describe <kind/name> | get <args> (read)"
                        .into(),
                    "restart <deploy/name> | scale <args> | apply <args> (mutate)".into(),
                    "delete <kind/name> | drain <node> (destructive)".into(),
                ],
                details: truncate(&details, 3200),
            })
        }
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        classify_k8s_action(&req.action)
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let (ns, uri_pod) = parse_k8s_uri(&req.uri);
        let action = req.action.trim().to_ascii_lowercase();
        let tier = classify_k8s_action(&action);
        let payload = req.payload.trim();
        let extra = tokenize_args(payload);

        let mut args: Vec<String> = Vec::new();
        match action.as_str() {
            "contexts" => {
                args.extend(["config".into(), "get-contexts".into()]);
            }
            "pods" | "deployments" | "services" | "nodes" | "ingress" | "configmaps" => {
                args.extend(["get".into(), action.clone()]);
                args.extend(extra);
                if action != "nodes" {
                    append_ns(&mut args, ns.as_deref());
                }
            }
            "events" => {
                args.extend([
                    "get".into(),
                    "events".into(),
                    "--sort-by=.lastTimestamp".into(),
                ]);
                args.extend(extra);
                append_ns(&mut args, ns.as_deref());
            }
            "get" | "describe" | "top" => {
                if extra.is_empty() {
                    return Err(format!("kubectl {action} requires a resource payload (e.g. 'pods' or 'pod/my-app')"));
                }
                args.push(action.clone());
                args.extend(extra);
                append_ns(&mut args, ns.as_deref());
            }
            "logs" => {
                args.extend(["logs".into(), "--tail=80".into()]);
                if let Some(pod) = uri_pod {
                    args.push(pod);
                    args.extend(extra);
                } else if !extra.is_empty() {
                    args.extend(extra);
                } else {
                    return Err("k8s logs requires a pod name in URI (`k8s://ns/pod`) or payload".into());
                }
                append_ns(&mut args, ns.as_deref());
            }
            "restart" => {
                if extra.is_empty() {
                    return Err("k8s restart requires payload like `deployment/api`".into());
                }
                args.extend(["rollout".into(), "restart".into()]);
                args.extend(extra);
                append_ns(&mut args, ns.as_deref());
            }
            "scale" | "apply" | "cordon" | "uncordon" | "delete" | "drain" => {
                if extra.is_empty() {
                    return Err(format!("kubectl {action} requires target arguments"));
                }
                args.push(action.clone());
                args.extend(extra);
                append_ns(&mut args, ns.as_deref());
            }
            other => {
                return Err(format!(
                    "Unsupported k8s action '{other}'. Use pods, deployments, services, nodes, events, contexts, logs, describe, get, top, restart, scale, or delete."
                ));
            }
        }

        let output = run_kubectl_vec(&args)?;
        Ok(ActionResult {
            ok: true,
            tier,
            output: truncate(&output, 4000),
        })
    }
}

pub fn parse_k8s_uri(uri: &str) -> (Option<String>, Option<String>) {
    let rest = uri
        .strip_prefix("k8s://")
        .or_else(|| uri.strip_prefix("kube://"))
        .unwrap_or("")
        .trim_matches('/');
    if rest.is_empty() || rest.eq_ignore_ascii_case("current") {
        return (None, None);
    }
    let mut parts = rest.splitn(2, '/');
    let ns = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let pod = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    (ns, pod)
}

pub fn classify_k8s_action(action: &str) -> SafetyTier {
    match action.trim().to_ascii_lowercase().as_str() {
        "pods" | "deployments" | "services" | "nodes" | "ingress" | "configmaps" | "events"
        | "contexts" | "get" | "describe" | "logs" | "top" => SafetyTier::Read,
        "delete" | "drain" | "taint" => SafetyTier::Destructive,
        _ => SafetyTier::Mutate,
    }
}

fn append_ns(args: &mut Vec<String>, ns: Option<&str>) {
    if let Some(n) = ns {
        if n == "all" || n == "*" {
            args.push("--all-namespaces".into());
        } else if !args.iter().any(|a| a == "-n" || a == "--namespace" || a == "-A" || a == "--all-namespaces") {
            args.push("-n".into());
            args.push(n.to_string());
        }
    }
}

fn run_kubectl(args: &[&str]) -> Result<String, String> {
    let v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    run_kubectl_vec(&v)
}

fn run_kubectl_vec(args: &[String]) -> Result<String, String> {
    let out = Command::new("kubectl")
        .args(args)
        .output()
        .map_err(|e| format!("failed running kubectl ({e}). Ensure kubectl is installed & configured."))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        return Err(if stderr.is_empty() {
            format!("kubectl exited with {}", out.status)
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
    fn parses_k8s_uris_and_classifies_safety() {
        assert_eq!(parse_k8s_uri("k8s://"), (None, None));
        assert_eq!(parse_k8s_uri("k8s://prod"), (Some("prod".into()), None));
        assert_eq!(
            parse_k8s_uri("kube://default/api-7f8b"),
            (Some("default".into()), Some("api-7f8b".into()))
        );

        assert_eq!(classify_k8s_action("logs"), SafetyTier::Read);
        assert_eq!(classify_k8s_action("events"), SafetyTier::Read);
        assert_eq!(classify_k8s_action("restart"), SafetyTier::Mutate);
        assert_eq!(classify_k8s_action("delete"), SafetyTier::Destructive);
        assert_eq!(classify_k8s_action("drain"), SafetyTier::Destructive);
    }
}

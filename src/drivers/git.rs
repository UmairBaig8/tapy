use std::path::Path;
use std::process::Command;

use crate::drivers::cli::tokenize_args;
use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};
use crate::sniffers::git::{inspect_git_repo, run_git};

/// Native Git repository driver for `git://<repo_root>` targets.
/// Supports instant context recovery (`status`, `diff`, `log`, `branches`) and safety-gated writes.
pub struct GitDriver;

impl TargetDriver for GitDriver {
    fn name(&self) -> &'static str {
        "git"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("git://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let repo_path = extract_repo_path(uri)?;
        let dir = Path::new(repo_path);
        let info = inspect_git_repo(dir, false)
            .ok_or_else(|| format!("Not a Git repository: {repo_path}"))?;

        let status = run_git(dir, &["status", "-s"]).unwrap_or_else(|| "(clean)".to_string());
        let log = run_git(dir, &["log", "-n", "8", "--oneline"])
            .unwrap_or_else(|| "(no commits yet)".to_string());
        let branches = run_git(dir, &["branch", "--list"]).unwrap_or_default();

        let summary = format!(
            "Git repo at {} on branch '{}' ({} dirty, ↑{} ahead, ↓{} behind)",
            info.root, info.branch, info.dirty_count, info.ahead, info.behind
        );

        let mut details = String::new();
        if let Some(remote) = info.remote {
            details.push_str(&format!("Remote origin: {remote}\n"));
        }
        details.push_str(&format!("\n--- Status ---\n{status}\n"));
        details.push_str(&format!("\n--- Recent Commits ---\n{log}\n"));
        if !branches.is_empty() {
            details.push_str(&format!("\n--- Branches ---\n{branches}\n"));
        }

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary,
            capabilities: vec![
                "status / diff / log / branches / show <ref> (read)".into(),
                "add / commit / stash / checkout (mutate)".into(),
                "reset / clean / force-push (destructive)".into(),
            ],
            details: truncate(&details, 3000),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        let args = build_git_args(&req.action, &req.payload);
        let first = args.first().map(String::as_str).unwrap_or("status");
        let joined = args.join(" ").to_ascii_lowercase();

        if joined.contains("--force")
            || joined.contains("reset --hard")
            || first == "clean"
            || (first == "branch" && args.iter().any(|a| a == "-D" || a == "-d"))
        {
            return SafetyTier::Destructive;
        }

        match first {
            "status" | "diff" | "log" | "show" | "branch" | "rev-parse" | "remote" | "tag" => {
                SafetyTier::Read
            }
            _ => SafetyTier::Mutate,
        }
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let repo_path = extract_repo_path(&req.uri)?;
        let args = build_git_args(&req.action, &req.payload);
        let tier = self.classify_safety(req);

        let out = Command::new("git")
            .arg("-C")
            .arg(repo_path)
            .args(&args)
            .output()
            .map_err(|e| format!("failed to run git: {e}"))?;

        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let mut combined = stdout;
        if !stderr.is_empty() {
            if !combined.is_empty() {
                combined.push('\n');
            }
            combined.push_str(&stderr);
        }
        if combined.is_empty() {
            combined = "(ok)".to_string();
        }

        Ok(ActionResult {
            ok: out.status.success(),
            tier,
            output: truncate(&combined, 4000),
        })
    }
}

fn extract_repo_path(uri: &str) -> Result<&str, String> {
    uri.strip_prefix("git://")
        .filter(|p| !p.is_empty())
        .ok_or_else(|| format!("Invalid Git URI: {uri}"))
}

fn build_git_args(action: &str, payload: &str) -> Vec<String> {
    let act = action.trim();
    let mut args = match act.to_ascii_lowercase().as_str() {
        "branches" => vec!["branch".to_string(), "--list".to_string()],
        "status" => vec!["status".to_string(), "-s".to_string()],
        "" => vec!["status".to_string(), "-s".to_string()],
        _ => tokenize_args(act),
    };
    if !payload.trim().is_empty() {
        args.extend(tokenize_args(payload));
    }
    args
}

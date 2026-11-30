use std::process::Command;

use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};

/// Zero-dependency GitHub driver (`gh://[owner/repo]`) powered by the authenticated `gh` CLI.
/// Inspects PRs, CI workflow runs, issues, and failed job logs without extra tokens or crates.
pub struct GithubDriver;

impl TargetDriver for GithubDriver {
    fn name(&self) -> &'static str {
        "github"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("gh://") || uri.starts_with("github://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let repo = parse_gh_repo(uri);
        let view = run_gh(&["repo", "view"], repo.as_deref())?;
        let prs = run_gh(&["pr", "list", "--limit", "5"], repo.as_deref()).unwrap_or_default();
        let runs = run_gh(&["run", "list", "--limit", "5"], repo.as_deref()).unwrap_or_default();

        let mut details = format!("{}\n", truncate(&view, 900));
        if !prs.is_empty() {
            details.push_str(&format!("\n--- Open PRs ---\n{prs}\n"));
        }
        if !runs.is_empty() {
            details.push_str(&format!("\n--- Recent CI Runs ---\n{runs}\n"));
        }

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary: format!(
                "GitHub repository ({})",
                repo.as_deref().unwrap_or("current repo")
            ),
            capabilities: vec![
                "prs | pr_view <#> | pr_diff <#> | pr_checks <#> | issues | issue_view <#> | runs | run_view <id> | run_logs <id> | releases (read)"
                    .into(),
                "issue_create <title | body> | pr_comment <# | body> | run_rerun <id> (mutate)"
                    .into(),
                "pr_merge <#> | pr_close <#> | issue_close <#> (destructive)".into(),
            ],
            details: truncate(&details, 3200),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        classify_gh_action(&req.action)
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let repo = parse_gh_repo(&req.uri);
        let action = req.action.trim().to_ascii_lowercase();
        let tier = classify_gh_action(&action);
        let payload = req.payload.trim();

        let output = match action.as_str() {
            "repo" | "status" => run_gh(&["repo", "view"], repo.as_deref())?,
            "prs" | "pr_list" => run_gh(&["pr", "list", "--limit", "15"], repo.as_deref())?,
            "pr_view" => {
                require_non_empty(payload, "pr_view requires a PR number")?;
                run_gh(&["pr", "view", payload], repo.as_deref())?
            }
            "pr_diff" => {
                require_non_empty(payload, "pr_diff requires a PR number")?;
                run_gh(&["pr", "diff", payload], repo.as_deref())?
            }
            "pr_checks" => {
                require_non_empty(payload, "pr_checks requires a PR number")?;
                run_gh(&["pr", "checks", payload], repo.as_deref())?
            }
            "issues" | "issue_list" => {
                run_gh(&["issue", "list", "--limit", "15"], repo.as_deref())?
            }
            "issue_view" => {
                require_non_empty(payload, "issue_view requires an issue number")?;
                run_gh(&["issue", "view", payload], repo.as_deref())?
            }
            "runs" | "workflows" => run_gh(&["run", "list", "--limit", "12"], repo.as_deref())?,
            "run_view" => {
                require_non_empty(payload, "run_view requires a workflow run ID")?;
                run_gh(&["run", "view", payload], repo.as_deref())?
            }
            "run_logs" => {
                require_non_empty(payload, "run_logs requires a workflow run ID")?;
                run_gh(&["run", "view", payload, "--log-failed"], repo.as_deref())?
            }
            "releases" => run_gh(&["release", "list", "--limit", "10"], repo.as_deref())?,
            "run_rerun" => {
                require_non_empty(payload, "run_rerun requires a workflow run ID")?;
                run_gh(&["run", "rerun", payload, "--failed"], repo.as_deref())?
            }
            "issue_create" => {
                let (title, body) = split_pipe(payload);
                require_non_empty(title, "issue_create payload: `<title> | <body>`")?;
                run_gh(&["issue", "create", "--title", title, "--body", body], repo.as_deref())?
            }
            "pr_comment" => {
                let (num, body) = split_pipe(payload);
                require_non_empty(num, "pr_comment payload: `<pr_num> | <comment>`")?;
                require_non_empty(body, "pr_comment requires a comment body")?;
                run_gh(&["pr", "comment", num, "--body", body], repo.as_deref())?
            }
            "issue_comment" => {
                let (num, body) = split_pipe(payload);
                require_non_empty(num, "issue_comment payload: `<issue_num> | <comment>`")?;
                require_non_empty(body, "issue_comment requires a comment body")?;
                run_gh(&["issue", "comment", num, "--body", body], repo.as_deref())?
            }
            "pr_merge" => {
                require_non_empty(payload, "pr_merge requires a PR number")?;
                run_gh(&["pr", "merge", payload], repo.as_deref())?
            }
            "pr_close" => {
                require_non_empty(payload, "pr_close requires a PR number")?;
                run_gh(&["pr", "close", payload], repo.as_deref())?
            }
            "issue_close" => {
                require_non_empty(payload, "issue_close requires an issue number")?;
                run_gh(&["issue", "close", payload], repo.as_deref())?
            }
            other => {
                return Err(format!(
                    "Unsupported gh action '{other}'. Use repo, prs, pr_view, pr_diff, pr_checks, issues, issue_view, runs, run_view, run_logs, releases, issue_create, pr_comment, run_rerun, pr_merge, pr_close, or issue_close."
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

pub fn parse_gh_repo(uri: &str) -> Option<String> {
    let rest = uri
        .strip_prefix("gh://")
        .or_else(|| uri.strip_prefix("github://"))?
        .trim_matches('/');
    if rest.is_empty() || rest == "." || rest.eq_ignore_ascii_case("current") {
        None
    } else {
        Some(rest.to_string())
    }
}

pub fn classify_gh_action(action: &str) -> SafetyTier {
    match action.trim().to_ascii_lowercase().as_str() {
        "repo" | "status" | "prs" | "pr_list" | "pr_view" | "pr_diff" | "pr_checks" | "issues"
        | "issue_list" | "issue_view" | "runs" | "workflows" | "run_view" | "run_logs"
        | "releases" => SafetyTier::Read,
        "pr_merge" | "pr_close" | "issue_close" | "release_delete" => SafetyTier::Destructive,
        _ => SafetyTier::Mutate,
    }
}

fn require_non_empty(s: &str, msg: &str) -> Result<(), String> {
    if s.trim().is_empty() {
        Err(msg.to_string())
    } else {
        Ok(())
    }
}

fn split_pipe(s: &str) -> (&str, &str) {
    match s.split_once('|') {
        Some((a, b)) => (a.trim(), b.trim()),
        None => (s.trim(), ""),
    }
}

fn run_gh(args: &[&str], repo: Option<&str>) -> Result<String, String> {
    let mut cmd = Command::new("gh");
    cmd.args(args);
    if let Some(r) = repo {
        cmd.args(["-R", r]);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("failed running GitHub CLI `gh` ({e}). Install with `brew install gh` and run `gh auth login`."))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        return Err(if stderr.is_empty() {
            format!("gh exited with {}", out.status)
        } else {
            stderr
        });
    }
    Ok(if stdout.is_empty() {
        "(none)".to_string()
    } else {
        stdout
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gh_uris_and_classifies_safety() {
        assert_eq!(parse_gh_repo("gh://"), None);
        assert_eq!(parse_gh_repo("gh://."), None);
        assert_eq!(
            parse_gh_repo("gh://UmairBaig8/tapy").as_deref(),
            Some("UmairBaig8/tapy")
        );

        assert_eq!(classify_gh_action("runs"), SafetyTier::Read);
        assert_eq!(classify_gh_action("run_logs"), SafetyTier::Read);
        assert_eq!(classify_gh_action("issue_create"), SafetyTier::Mutate);
        assert_eq!(classify_gh_action("pr_merge"), SafetyTier::Destructive);
    }
}

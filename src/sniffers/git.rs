use std::path::Path;
use std::process::Command;

use crate::model::{Confidence, Target, TargetKind};
use crate::sniffers::Sniffer;

/// Fast Git repository summary used by both `GitSniffer` and multi-repo `WorkspaceRadar`.
#[derive(Debug, Clone)]
pub struct GitSummary {
    pub root: String,
    pub branch: String,
    pub dirty_count: usize,
    pub ahead: usize,
    pub behind: usize,
    pub remote: Option<String>,
    pub last_commit_age: Option<String>,
    pub last_commit_subject: Option<String>,
}

/// Detects Git state for the current project (branch, dirty files, unpushed commits, last commit).
pub struct GitSniffer;

impl Sniffer for GitSniffer {
    fn name(&self) -> &'static str {
        "git"
    }

    fn sniff(&self, root: &Path) -> Vec<Target> {
        let Some(info) = inspect_git_repo(root, false) else {
            return Vec::new();
        };

        let mut status_parts = Vec::new();
        if info.dirty_count > 0 {
            status_parts.push(format!("{} dirty", info.dirty_count));
        } else {
            status_parts.push("clean".to_string());
        }
        if info.ahead > 0 {
            status_parts.push(format!("↑{} unpushed", info.ahead));
        }
        if info.behind > 0 {
            status_parts.push(format!("↓{} behind", info.behind));
        }

        let mut summary = format!("branch '{}' ({})", info.branch, status_parts.join(", "));
        if let (Some(age), Some(subj)) = (&info.last_commit_age, &info.last_commit_subject) {
            summary.push_str(&format!(" · last: {age} — {subj}"));
        }

        let mut hints = vec![format!("branch:{}", info.branch)];
        if info.dirty_count > 0 {
            hints.push(format!("dirty:{}", info.dirty_count));
        }
        if info.ahead > 0 {
            hints.push(format!("ahead:{}", info.ahead));
        }
        if let Some(remote) = &info.remote {
            hints.push(format!("remote:{remote}"));
        }

        vec![Target {
            uri: format!("git://{}", info.root),
            kind: TargetKind::Git,
            name: format!("Git: {} [{}]", repo_label(&info.root), info.branch),
            summary,
            source_sniffer: "git",
            confidence: Confidence::High,
            hints,
        }]
    }
}

/// Inspects Git metadata for `dir`. If `strict_dir_only` is true, only inspects if `dir/.git` exists
/// (prevents child folders inside a non-git workspace from walking up to a parent git repo).
pub fn inspect_git_repo(dir: &Path, strict_dir_only: bool) -> Option<GitSummary> {
    if strict_dir_only && !dir.join(".git").exists() {
        return None;
    }

    let top = run_git(dir, &["rev-parse", "--show-toplevel"])?;
    let branch = run_git(dir, &["rev-parse", "--abbrev-ref", "HEAD"])
        .unwrap_or_else(|| "HEAD".to_string());

    // `git status --porcelain=v1 --branch` returns branch tracking + dirty lines in ONE process!
    let status_out = run_git(dir, &["status", "--porcelain=v1", "--branch"]).unwrap_or_default();
    let mut dirty_count = 0usize;
    let mut ahead = 0usize;
    let mut behind = 0usize;

    for (idx, line) in status_out.lines().enumerate() {
        if idx == 0 && line.starts_with("## ") {
            let (a, b) = parse_ahead_behind(line);
            ahead = a;
            behind = b;
        } else if !line.trim().is_empty() {
            dirty_count += 1;
        }
    }

    let remote = run_git(dir, &["remote", "get-url", "origin"]).map(|u| sanitize_remote(&u));
    let (last_commit_age, last_commit_subject) = run_git(dir, &["log", "-1", "--format=%cr\t%s"])
        .and_then(|line| {
            let (age, subj) = line.split_once('\t')?;
            Some((Some(age.trim().to_string()), Some(subj.trim().to_string())))
        })
        .unwrap_or((None, None));

    Some(GitSummary {
        root: top,
        branch,
        dirty_count,
        ahead,
        behind,
        remote,
        last_commit_age,
        last_commit_subject,
    })
}

pub fn run_git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn parse_ahead_behind(branch_header: &str) -> (usize, usize) {
    let Some(bracket_start) = branch_header.find('[') else {
        return (0, 0);
    };
    let Some(bracket_end) = branch_header[bracket_start..].find(']') else {
        return (0, 0);
    };
    let inside = &branch_header[bracket_start + 1..bracket_start + bracket_end];
    let mut ahead = 0usize;
    let mut behind = 0usize;
    for part in inside.split(',') {
        let p = part.trim();
        if let Some(n) = p.strip_prefix("ahead ") {
            ahead = n.trim().parse().unwrap_or(0);
        } else if let Some(n) = p.strip_prefix("behind ") {
            behind = n.trim().parse().unwrap_or(0);
        }
    }
    (ahead, behind)
}

fn sanitize_remote(url: &str) -> String {
    // Strip embedded auth tokens from https://token@github.com/...
    if let Some((scheme, rest)) = url.split_once("://") {
        if let Some((_, host_part)) = rest.split_once('@') {
            return format!("{scheme}://{host_part}");
        }
    }
    url.to_string()
}

fn repo_label(path: &str) -> &str {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ahead_behind_and_sanitizes_remote() {
        assert_eq!(
            parse_ahead_behind("## main...origin/main [ahead 2, behind 1]"),
            (2, 1)
        );
        assert_eq!(parse_ahead_behind("## main...origin/main [ahead 5]"), (5, 0));
        assert_eq!(parse_ahead_behind("## main...origin/main"), (0, 0));
        assert_eq!(
            sanitize_remote("https://ghp_secret@github.com/user/repo.git"),
            "https://github.com/user/repo.git"
        );
    }
}

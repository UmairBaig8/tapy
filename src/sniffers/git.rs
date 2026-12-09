use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::model::{Confidence, Target, TargetKind, TargetScope};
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
            scope: TargetScope::Local,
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
    let (top_path, git_dir) = find_git_root_and_dir(dir, strict_dir_only)?;
    let top = top_path.to_string_lossy().to_string();

    // Read branch and origin remote directly from `.git/HEAD` and `.git/config` (zero subprocesses).
    let branch = read_head_branch(&git_dir).unwrap_or_else(|| "HEAD".to_string());
    let remote = read_origin_remote(&git_dir).map(|u| sanitize_remote(&u));

    // Run only the two remaining git queries in parallel (instead of 5 sequential spawns).
    let (status_out, log_out) = std::thread::scope(|s| {
        let h_status = s.spawn(|| {
            run_git(&top_path, &["status", "--porcelain=v1", "--branch"]).unwrap_or_default()
        });
        let h_log = s.spawn(|| run_git(&top_path, &["log", "-1", "--format=%cr\t%s"]));
        (
            h_status.join().unwrap_or_default(),
            h_log.join().ok().flatten(),
        )
    });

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

    let (last_commit_age, last_commit_subject) = log_out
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

/// Locates the repo root and resolved `.git` directory (handling worktree/submodule `.git` files)
/// directly on disk without spawning `git rev-parse`.
fn find_git_root_and_dir(dir: &Path, strict_dir_only: bool) -> Option<(PathBuf, PathBuf)> {
    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(dir)
    };

    if strict_dir_only {
        let dot_git = abs.join(".git");
        let git_dir = resolve_git_dir(&abs, &dot_git)?;
        return Some((abs, git_dir));
    }

    for ancestor in abs.ancestors() {
        let dot_git = ancestor.join(".git");
        if let Some(git_dir) = resolve_git_dir(ancestor, &dot_git) {
            return Some((ancestor.to_path_buf(), git_dir));
        }
    }
    None
}

fn resolve_git_dir(repo_root: &Path, dot_git: &Path) -> Option<PathBuf> {
    let meta = fs::metadata(dot_git).ok()?;
    if meta.is_dir() {
        return Some(dot_git.to_path_buf());
    }
    if meta.is_file() {
        let raw = fs::read_to_string(dot_git).ok()?;
        let line = raw.lines().next()?.trim();
        let target = line.strip_prefix("gitdir:")?.trim();
        let p = Path::new(target);
        return Some(if p.is_absolute() {
            p.to_path_buf()
        } else {
            repo_root.join(p)
        });
    }
    None
}

fn read_head_branch(git_dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    Some(parse_head_contents(&raw))
}

fn parse_head_contents(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(branch) = trimmed.strip_prefix("ref: refs/heads/") {
        branch.trim().to_string()
    } else if let Some(ref_name) = trimmed.strip_prefix("ref: ") {
        ref_name.trim().to_string()
    } else {
        "HEAD".to_string()
    }
}

fn read_origin_remote(git_dir: &Path) -> Option<String> {
    // Worktrees store shared config in `<git_dir>/<commondir>/config`.
    let config_path = if let Ok(common) = fs::read_to_string(git_dir.join("commondir")) {
        let rel = common.trim();
        let base = Path::new(rel);
        let common_dir = if base.is_absolute() {
            base.to_path_buf()
        } else {
            git_dir.join(base)
        };
        common_dir.join("config")
    } else {
        git_dir.join("config")
    };
    let raw = fs::read_to_string(config_path).ok()?;
    parse_origin_url_from_config(&raw)
}

fn parse_origin_url_from_config(config: &str) -> Option<String> {
    let mut in_origin = false;
    for raw_line in config.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_origin = line == "[remote \"origin\"]";
            continue;
        }
        if in_origin {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim().eq_ignore_ascii_case("url") {
                    let val = v.trim();
                    if !val.is_empty() {
                        return Some(val.to_string());
                    }
                }
            }
        }
    }
    None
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

    #[test]
    fn parses_head_and_origin_config_without_subprocesses() {
        assert_eq!(parse_head_contents("ref: refs/heads/main\n"), "main");
        assert_eq!(
            parse_head_contents("ref: refs/heads/feat/fast-git\n"),
            "feat/fast-git"
        );
        assert_eq!(
            parse_head_contents("237b5d4abcdef1234567890abcdef1234567890a\n"),
            "HEAD"
        );

        let cfg = r#"
[core]
    repositoryformatversion = 0
[remote "upstream"]
    url = https://github.com/other/repo.git
[remote "origin"]
    url = https://ghp_secret@github.com/UmairBaig8/tapy.git
    fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
    remote = origin
"#;
        let origin = parse_origin_url_from_config(cfg).unwrap();
        assert_eq!(
            sanitize_remote(&origin),
            "https://github.com/UmairBaig8/tapy.git"
        );
    }
}

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::audit::{append_audit_in, sha256_hex, AuditInput};
use crate::context::{resolve_context, ContextScope};
use crate::drivers::SafetyTier;
use crate::json::{parse_json, JsonValue};
use crate::memory::{load_config, tapy_home};

const MAX_SHADOW_FILE_BYTES: u64 = 16 * 1024 * 1024;

const DEFAULT_SHADOW_EXCLUDE: &str = "\
# Managed by tapy shadow — never touch user's real .git or bloat build caches
.git/
.git
node_modules/
target/
.venv/
venv/
__pycache__/
.pytest_cache/
.mypy_cache/
.next/
.nuxt/
.svelte-kit/
.turbo/
.cache/
dist/
build/
out/
coverage/
.DS_Store
Thumbs.db
*.sqlite
*.sqlite3
*.sqlite-wal
*.sqlite-shm
*.db
*.duckdb
*.duckdb.wal
*.parquet
*.zip
*.tar
*.tar.gz
*.tgz
*.zst
*.dmg
*.iso
*.mp4
*.mov
*.mkv
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowCommit {
    pub sha: String,
    pub short_sha: String,
    pub ts_secs: u64,
    pub message: String,
    pub root: PathBuf,
}

#[derive(Debug, Clone)]
pub struct ShadowStatus {
    pub root: PathBuf,
    pub active: bool,
    pub disabled: bool,
    pub shadow_dir: PathBuf,
    pub commits: Vec<ShadowCommit>,
    pub dirty_files: Vec<String>,
}

pub fn shadows_root(home: &Path) -> PathBuf {
    home.join("shadows")
}

pub fn project_shadow_id(root: &Path) -> String {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let digest = sha256_hex(canonical.to_string_lossy().as_bytes());
    digest[..16].to_string()
}

pub fn shadow_git_dir_for(home: &Path, root: &Path) -> PathBuf {
    shadows_root(home).join(format!("{}.git", project_shadow_id(root)))
}

fn shadow_meta_path_for(home: &Path, root: &Path) -> PathBuf {
    shadows_root(home).join(format!("{}.json", project_shadow_id(root)))
}

#[cfg(unix)]
fn restrict_dir_0700(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_dir_0700(_dir: &Path) {}

#[cfg(unix)]
fn restrict_file_0600(file: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(file, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_file_0600(_file: &Path) {}

fn is_forbidden_shadow_root(dir: &Path) -> bool {
    let canonical = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let s = canonical.to_string_lossy();
    if s == "/" || s == "/tmp" || s == "/private/tmp" || s == "/var" || s == "/private/var"
        || s == "/etc" || s == "/private/etc" || s == "/usr" || s == "/System" || s == "/Library"
        || s == "/Users" || s == "/home"
    {
        return true;
    }
    if let Some(home) = env::var_os("HOME") {
        let h = PathBuf::from(home);
        let hc = h.canonicalize().unwrap_or(h);
        if canonical == hc {
            return true;
        }
    }
    false
}

fn read_shadow_meta(home: &Path, root: &Path) -> (Option<String>, bool) {
    let meta_path = shadow_meta_path_for(home, root);
    let Ok(raw) = fs::read_to_string(meta_path) else {
        return (None, false);
    };
    let Ok(v) = parse_json(&raw) else {
        return (None, false);
    };
    let stored_root = v.get_str("root").map(String::from);
    let disabled = matches!(v.get("disabled"), Some(JsonValue::Bool(true)));
    (stored_root, disabled)
}

fn write_shadow_meta(home: &Path, root: &Path, disabled: bool) -> Result<(), String> {
    let dir = shadows_root(home);
    fs::create_dir_all(&dir).map_err(|e| format!("failed creating shadows dir: {e}"))?;
    restrict_dir_0700(&dir);
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let mut map = BTreeMap::new();
    map.insert(
        "root".into(),
        JsonValue::String(canonical.display().to_string()),
    );
    map.insert("disabled".into(), JsonValue::Bool(disabled));
    let path = shadow_meta_path_for(home, &canonical);
    fs::write(&path, JsonValue::Object(map).to_json_string())
        .map_err(|e| format!("failed writing shadow metadata: {e}"))?;
    restrict_file_0600(&path);
    Ok(())
}

pub fn is_shadow_active_in(home: &Path, root: &Path) -> bool {
    shadow_git_dir_for(home, root).join("HEAD").is_file()
}

pub fn is_shadow_disabled_in(home: &Path, root: &Path) -> bool {
    read_shadow_meta(home, root).1
}

/// Resolves whether a given path/directory belongs to a project eligible for automatic
/// zero-config Shadow Git checkpointing. Never auto-enables on `$HOME`, `/`, `/tmp`,
/// or multi-project workspaces unless explicitly turned on with `tapy shadow on`.
pub fn resolve_auto_shadow_root_in(home: &Path, target: &Path) -> Option<PathBuf> {
    let cfg = load_config();
    if cfg.shadow_undo == Some(false) {
        return None;
    }

    let probe_dir = if target.is_dir() {
        target.to_path_buf()
    } else {
        target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .or_else(|| env::current_dir().ok())?
    };

    if !probe_dir.is_dir() {
        return None;
    }

    let ctx = resolve_context(&probe_dir);
    let candidate = ctx.root.canonicalize().unwrap_or(ctx.root);
    if is_forbidden_shadow_root(&candidate) || is_shadow_disabled_in(home, &candidate) {
        return None;
    }

    match ctx.scope {
        ContextScope::Project { .. } | ContextScope::Standalone => Some(candidate),
        ContextScope::Workspace { .. } => {
            if is_shadow_active_in(home, &candidate) {
                Some(candidate)
            } else {
                None
            }
        }
    }
}

/// Silently creates an initial Shadow Git baseline when `tapy setup` runs inside a
/// normal project or newly created folder (skips `$HOME`, `/`, `/tmp`, and multi-repo workspaces).
pub fn auto_baseline_for_setup_in(home: &Path, dir: &Path) -> Option<ShadowCommit> {
    let root = resolve_auto_shadow_root_in(home, dir)?;
    if is_shadow_active_in(home, &root) {
        return shadow_log_in(home, &root, 1).into_iter().next();
    }
    create_checkpoint_in(home, &root, "initial baseline (setup)", "setup")
        .ok()
        .flatten()
        .or_else(|| shadow_log_in(home, &root, 1).into_iter().next())
}

pub fn auto_baseline_for_setup(dir: &Path) -> Option<ShadowCommit> {
    auto_baseline_for_setup_in(&tapy_home(), dir)
}

/// Resolves the target directory for explicit user commands (`tapy checkpoint`, `tapy shadow`).
pub fn resolve_explicit_shadow_root(dir: &Path) -> Result<PathBuf, String> {
    let probe = if dir.is_dir() {
        dir.to_path_buf()
    } else {
        dir.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    };
    let ctx = resolve_context(&probe);
    let candidate = match ctx.scope {
        ContextScope::Project { .. } => ctx.root,
        _ => probe,
    };
    let canonical = candidate
        .canonicalize()
        .map_err(|e| format!("cannot access {}: {e}", candidate.display()))?;
    if is_forbidden_shadow_root(&canonical) {
        return Err(format!(
            "Refusing to enable shadow Git on protected root directory {}",
            canonical.display()
        ));
    }
    Ok(canonical)
}

fn shadow_git_cmd(shadow_dir: &Path, root: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("--git-dir")
        .arg(shadow_dir)
        .arg("--work-tree")
        .arg(root);
    cmd
}

/// Lazily initializes `~/.tapy/shadows/<hash>.git` with safe excludes (never touches project `.git/`).
pub fn ensure_shadow_in(home: &Path, root: &Path) -> Result<PathBuf, String> {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    if is_forbidden_shadow_root(&canonical) {
        return Err(format!(
            "Refusing to shadow protected path {}",
            canonical.display()
        ));
    }
    let shadow_dir = shadow_git_dir_for(home, &canonical);
    if shadow_dir.join("HEAD").is_file() {
        let _ = write_shadow_meta(home, &canonical, false);
        return Ok(shadow_dir);
    }

    let parent = shadows_root(home);
    fs::create_dir_all(&parent).map_err(|e| format!("failed creating shadows dir: {e}"))?;
    restrict_dir_0700(&parent);
    fs::create_dir_all(&shadow_dir).map_err(|e| format!("failed creating shadow repo: {e}"))?;
    restrict_dir_0700(&shadow_dir);

    let out = Command::new("git")
        .args(["init", "--bare", "--quiet"])
        .arg(&shadow_dir)
        .output()
        .map_err(|e| format!("git unavailable for shadow timeline: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("git init --bare failed: {stderr}"));
    }

    // Write safe exclude rules so `.git/`, build caches, and binary DBs are never indexed.
    let info_dir = shadow_dir.join("info");
    let _ = fs::create_dir_all(&info_dir);
    let exclude_path = info_dir.join("exclude");
    fs::write(&exclude_path, DEFAULT_SHADOW_EXCLUDE)
        .map_err(|e| format!("failed writing shadow exclude rules: {e}"))?;

    // Set local-only Git identity inside the shadow repo (never touches ~/.gitconfig or user's repo).
    for (k, v) in [
        ("user.name", "tapy shadow"),
        ("user.email", "shadow@tapy.local"),
        ("core.autocrlf", "false"),
        ("core.quotepath", "false"),
        ("commit.gpgsign", "false"),
    ] {
        let _ = Command::new("git")
            .arg("--git-dir")
            .arg(&shadow_dir)
            .args(["config", k, v])
            .output();
    }

    write_shadow_meta(home, &canonical, false)?;
    Ok(shadow_dir)
}

fn shadow_has_head(shadow_dir: &Path) -> bool {
    Command::new("git")
        .arg("--git-dir")
        .arg(shadow_dir)
        .args(["rev-parse", "--verify", "--quiet", "HEAD"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Lists dirty/changed relative paths in the project according to Shadow Git (manual + Bash + LLM).
pub fn shadow_dirty_files_in(home: &Path, root: &Path) -> Vec<String> {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let shadow_dir = shadow_git_dir_for(home, &canonical);
    if !shadow_dir.join("HEAD").is_file() {
        return Vec::new();
    }
    let Ok(out) = shadow_git_cmd(&shadow_dir, &canonical)
        .args(["status", "--porcelain", "-uall"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim_end().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// Takes a real Git commit in `~/.tapy/shadows/<hash>.git`, skipping oversized files (`> 16 MiB`).
/// Returns `Ok(None)` if nothing changed since the previous shadow checkpoint.
pub fn create_checkpoint_in(
    home: &Path,
    root: &Path,
    message: &str,
    source: &str,
) -> Result<Option<ShadowCommit>, String> {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let shadow_dir = ensure_shadow_in(home, &canonical)?;

    // Check what changed (using -z for safe paths with spaces).
    let status_out = shadow_git_cmd(&shadow_dir, &canonical)
        .args(["status", "--porcelain", "-uall", "-z"])
        .output()
        .map_err(|e| format!("shadow git status failed: {e}"))?;
    if !status_out.status.success() {
        let stderr = String::from_utf8_lossy(&status_out.stderr).trim().to_string();
        return Err(format!("shadow git status error: {stderr}"));
    }

    let has_head = shadow_has_head(&shadow_dir);
    let mut stage_paths: Vec<String> = Vec::new();
    let mut has_deletes_or_mods = false;

    for entry in status_out.stdout.split(|&b| b == 0) {
        if entry.len() < 4 {
            continue;
        }
        let code = &entry[..2];
        let rel = String::from_utf8_lossy(&entry[3..]).to_string();
        if rel.is_empty() || rel == ".git" || rel.starts_with(".git/") {
            continue;
        }
        if code == b"??" {
            let full = canonical.join(&rel);
            if let Ok(meta) = fs::symlink_metadata(&full) {
                if meta.is_file() && meta.len() <= MAX_SHADOW_FILE_BYTES {
                    stage_paths.push(rel);
                }
            }
        } else {
            has_deletes_or_mods = true;
            let full = canonical.join(&rel);
            if !full.exists() {
                stage_paths.push(rel);
            } else if let Ok(meta) = fs::symlink_metadata(&full) {
                if meta.len() <= MAX_SHADOW_FILE_BYTES {
                    stage_paths.push(rel);
                }
            }
        }
    }

    if stage_paths.is_empty() && !has_deletes_or_mods && has_head {
        return Ok(None);
    }

    if has_deletes_or_mods {
        let _ = shadow_git_cmd(&shadow_dir, &canonical)
            .args(["add", "-u"])
            .output();
    }
    for chunk in stage_paths.chunks(120) {
        let mut add_cmd = shadow_git_cmd(&shadow_dir, &canonical);
        add_cmd.args(["add", "--"]);
        for p in chunk {
            add_cmd.arg(p);
        }
        let _ = add_cmd.output();
    }

    // Check if index actually differs from HEAD (or if initial commit).
    if has_head {
        let diff_cached = shadow_git_cmd(&shadow_dir, &canonical)
            .args(["diff", "--cached", "--quiet"])
            .status();
        if matches!(diff_cached, Ok(s) if s.success()) {
            return Ok(None);
        }
    }

    let msg = if message.trim().is_empty() {
        format!("checkpoint ({source})")
    } else {
        message.trim().to_string()
    };

    let commit_out = shadow_git_cmd(&shadow_dir, &canonical)
        .args([
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "--allow-empty",
            "-m",
            &msg,
        ])
        .output()
        .map_err(|e| format!("shadow git commit failed: {e}"))?;
    if !commit_out.status.success() {
        let stderr = String::from_utf8_lossy(&commit_out.stderr).trim().to_string();
        return Err(format!("shadow git commit error: {stderr}"));
    }

    let latest = shadow_log_in(home, &canonical, 1)
        .into_iter()
        .next()
        .ok_or_else(|| "shadow commit created but could not read HEAD".to_string())?;

    if !msg.starts_with("auto:") {
        let _ = append_audit_in(
            home,
            AuditInput {
                source,
                target: &canonical.display().to_string(),
                action: "shadow_checkpoint",
                tier: SafetyTier::Read,
                decision: "allowed",
                payload: &format!("{} {}", latest.short_sha, latest.message),
                reason: "",
                duration_ms: 0,
                undo_id: None,
            },
        );
    }

    Ok(Some(latest))
}

/// Under-the-hood automatic checkpoint router:
/// If `target` is inside an eligible project (not `$HOME`, `/`, `/tmp`, or a multi-repo workspace),
/// lazily initializes `~/.tapy/shadows/<hash>.git` and commits current state before a mutation.
/// Returns the latest ShadowCommit (either newly created or existing HEAD if tree was already clean).
pub fn auto_checkpoint_for_path_in(
    home: &Path,
    target: &Path,
    reason: &str,
    source: &str,
) -> Option<ShadowCommit> {
    let root = resolve_auto_shadow_root_in(home, target)?;
    match create_checkpoint_in(home, &root, &format!("auto: {reason}"), source) {
        Ok(Some(c)) => Some(c),
        Ok(None) => shadow_log_in(home, &root, 1).into_iter().next(),
        Err(_) => None,
    }
}

pub fn auto_checkpoint_for_path(
    target: &Path,
    reason: &str,
    source: &str,
) -> Option<ShadowCommit> {
    auto_checkpoint_for_path_in(&tapy_home(), target, reason, source)
}

pub fn shadow_log_in(home: &Path, root: &Path, limit: usize) -> Vec<ShadowCommit> {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let shadow_dir = shadow_git_dir_for(home, &canonical);
    if !shadow_dir.join("HEAD").is_file() {
        return Vec::new();
    }
    let lim = limit.clamp(1, 100).to_string();
    let Ok(out) = Command::new("git")
        .arg("--git-dir")
        .arg(&shadow_dir)
        .args(["log", "-n", &lim, "--format=%H\t%h\t%ct\t%s"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(4, '\t');
            let sha = parts.next()?.trim().to_string();
            let short_sha = parts.next()?.trim().to_string();
            let ts_secs = parts.next()?.trim().parse::<u64>().unwrap_or(0);
            let message = parts.next().unwrap_or("").trim().to_string();
            if sha.is_empty() {
                None
            } else {
                Some(ShadowCommit {
                    sha,
                    short_sha,
                    ts_secs,
                    message,
                    root: canonical.clone(),
                })
            }
        })
        .collect()
}

pub fn shadow_status_in(home: &Path, dir: &Path) -> Result<ShadowStatus, String> {
    let root = resolve_explicit_shadow_root(dir)?;
    let shadow_dir = shadow_git_dir_for(home, &root);
    let active = shadow_dir.join("HEAD").is_file();
    let disabled = is_shadow_disabled_in(home, &root);
    let commits = if active {
        shadow_log_in(home, &root, 15)
    } else {
        Vec::new()
    };
    let dirty_files = if active {
        shadow_dirty_files_in(home, &root)
    } else {
        Vec::new()
    };
    Ok(ShadowStatus {
        root,
        active,
        disabled,
        shadow_dir,
        commits,
        dirty_files,
    })
}

/// Real native `git diff` between last shadow checkpoint (or `rev`) and current project files
/// (sees manual edits, Bash commands, and LLM edits together).
pub fn shadow_diff_in(
    home: &Path,
    root: &Path,
    rev: Option<&str>,
    file_filter: Option<&Path>,
) -> Result<String, String> {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let shadow_dir = shadow_git_dir_for(home, &canonical);
    if !shadow_dir.join("HEAD").is_file() {
        return Err(format!(
            "No shadow timeline yet for {} (run `tapy checkpoint` or let tapy auto-checkpoint on your next edit).",
            canonical.display()
        ));
    }
    let target_rev = rev.unwrap_or("HEAD");
    if target_rev.starts_with('-') {
        return Err(format!("Invalid shadow revision '{target_rev}'"));
    }

    let mut cmd = shadow_git_cmd(&shadow_dir, &canonical);
    cmd.args(["diff", target_rev]);
    let rel_filter = if let Some(fp) = file_filter {
        let rel = relativize_under(&canonical, fp)?;
        cmd.arg("--").arg(&rel);
        Some(rel)
    } else {
        None
    };
    let out = cmd
        .output()
        .map_err(|e| format!("shadow git diff failed: {e}"))?;
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();

    // Also include untracked newly created files since the checkpoint (whole project or matching file).
    let dirty = shadow_dirty_files_in(home, &canonical);
    let untracked: Vec<&str> = dirty
        .iter()
        .filter_map(|l| l.strip_prefix("?? ").map(str::trim))
        .collect();
    if let Some(ref rel) = rel_filter {
        let rel_str = rel.to_string_lossy();
        if text.trim().is_empty() && untracked.iter().any(|u| *u == rel_str.as_ref()) {
            let full = canonical.join(rel);
            let no_idx = Command::new("git")
                .args(["diff", "--no-index", "--", "/dev/null"])
                .arg(&full)
                .output();
            if let Ok(o) = no_idx {
                let d = String::from_utf8_lossy(&o.stdout).to_string();
                if !d.trim().is_empty() {
                    text = d;
                } else {
                    text = format!("# Untracked file added since checkpoint {target_rev}:\n  + {rel_str}\n");
                }
            }
        }
    } else if !untracked.is_empty() {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str("# Untracked files added since last checkpoint:\n");
        for u in untracked {
            text.push_str("  + ");
            text.push_str(u);
            text.push('\n');
        }
    }

    if text.trim().is_empty() {
        Ok(format!(
            "No changes since shadow checkpoint {target_rev} in {}.",
            canonical.display()
        ))
    } else {
        Ok(text)
    }
}

fn relativize_under(root: &Path, target: &Path) -> Result<PathBuf, String> {
    let abs = if target.is_absolute() {
        target.to_path_buf()
    } else {
        env::current_dir()
            .map_err(|e| format!("cwd error: {e}"))?
            .join(target)
    };
    let norm_abs = abs.canonicalize().unwrap_or(abs);
    let norm_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    norm_abs
        .strip_prefix(&norm_root)
        .map(Path::to_path_buf)
        .map_err(|_| {
            format!(
                "{} is outside shadow project root {}",
                norm_abs.display(),
                norm_root.display()
            )
        })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Deleted,
    Modified,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChangeItem {
    pub seq: usize,
    pub kind: ChangeKind,
    /// 1-based line range in the current file (for Deleted, `line_start` is the preceding line, 0 = top).
    pub line_start: usize,
    pub line_end: usize,
    /// 0-based splice parameters into current file lines to UNDO this item.
    pub splice_start: usize,
    pub splice_remove: usize,
    pub restore_lines: Vec<String>,
    pub preview: String,
}

fn format_line_preview(s: &str) -> String {
    if s.is_empty() {
        "(blank line)".to_string()
    } else if s.chars().count() > 72 {
        let head: String = s.chars().take(69).collect();
        format!("{head}...")
    } else {
        s.to_string()
    }
}

fn parse_hunk_header(header: &str) -> Option<(usize, usize, usize, usize)> {
    // Format: @@ -old_start[,old_count] +new_start[,new_count] @@...
    let rest = header.strip_prefix("@@ -")?;
    let (ranges, _) = rest.split_once(" @@")?;
    let (old_part, new_part) = ranges.split_once(" +")?;
    let parse_pair = |p: &str| -> Option<(usize, usize)> {
        if let Some((a, b)) = p.split_once(',') {
            Some((a.parse().ok()?, b.parse().ok()?))
        } else {
            Some((p.parse().ok()?, 1))
        }
    };
    let (os, oc) = parse_pair(old_part)?;
    let (ns, nc) = parse_pair(new_part)?;
    Some((os, oc, ns, nc))
}

/// Parses `git diff -U0` output into human- and AI-friendly atomic line change items.
pub fn parse_unified_diff_items(diff_text: &str) -> Vec<FileChangeItem> {
    let mut items = Vec::new();
    let mut seq = 0usize;
    let lines: Vec<&str> = diff_text.lines().collect();
    let mut i = 0usize;

    while i < lines.len() {
        if !lines[i].starts_with("@@ -") {
            i += 1;
            continue;
        }
        let Some((_, old_count, new_start, new_count)) = parse_hunk_header(lines[i]) else {
            i += 1;
            continue;
        };
        i += 1;

        let mut old_lines: Vec<String> = Vec::new();
        let mut new_lines: Vec<String> = Vec::new();
        while i < lines.len()
            && !lines[i].starts_with("@@ -")
            && !lines[i].starts_with("diff --git ")
        {
            let l = lines[i];
            if let Some(rest) = l.strip_prefix('-') {
                old_lines.push(rest.to_string());
            } else if let Some(rest) = l.strip_prefix('+') {
                new_lines.push(rest.to_string());
            }
            // Ignore `\ No newline at end of file` and any context lines.
            i += 1;
        }

        if old_count == 0 && new_count > 0 {
            // Pure additions: each added line is an independent selectable item.
            for (k, nl) in new_lines.iter().enumerate() {
                let ln = new_start + k;
                items.push(FileChangeItem {
                    seq,
                    kind: ChangeKind::Added,
                    line_start: ln,
                    line_end: ln,
                    splice_start: ln.saturating_sub(1),
                    splice_remove: 1,
                    restore_lines: Vec::new(),
                    preview: format!("+ line {:<4} {}", ln, format_line_preview(nl)),
                });
                seq += 1;
            }
        } else if old_count > 0 && new_count == 0 {
            // Pure deletions: each deleted line can be re-inserted cleanly at `new_start`.
            for ol in &old_lines {
                let loc = if new_start == 0 {
                    "top of file".to_string()
                } else {
                    format!("after line {new_start}")
                };
                items.push(FileChangeItem {
                    seq,
                    kind: ChangeKind::Deleted,
                    line_start: new_start,
                    line_end: new_start,
                    splice_start: new_start,
                    splice_remove: 0,
                    restore_lines: vec![ol.clone()],
                    preview: format!("- ({loc}) {}", format_line_preview(ol)),
                });
                seq += 1;
            }
        } else if old_lines.len() == new_lines.len() && !old_lines.is_empty() {
            // 1-to-1 modified lines: each line can be reverted independently!
            for (k, (ol, nl)) in old_lines.iter().zip(new_lines.iter()).enumerate() {
                let ln = new_start + k;
                items.push(FileChangeItem {
                    seq,
                    kind: ChangeKind::Modified,
                    line_start: ln,
                    line_end: ln,
                    splice_start: ln.saturating_sub(1),
                    splice_remove: 1,
                    restore_lines: vec![ol.clone()],
                    preview: format!(
                        "~ line {:<4} \"{}\" -> \"{}\"",
                        ln,
                        format_line_preview(ol),
                        format_line_preview(nl)
                    ),
                });
                seq += 1;
            }
        } else if !old_lines.is_empty() || !new_lines.is_empty() {
            // Mixed block (different old vs new line counts): emit every `-` and `+` line
            // independently so humans and AI can undo ANY single line cleanly without touching others!
            let del_splice_start = new_start.saturating_sub(1);
            for ol in &old_lines {
                items.push(FileChangeItem {
                    seq,
                    kind: ChangeKind::Deleted,
                    line_start: 0,
                    line_end: 0,
                    splice_start: del_splice_start,
                    splice_remove: 0,
                    restore_lines: vec![ol.clone()],
                    preview: format!("- (at line {new_start}) {}", format_line_preview(ol)),
                });
                seq += 1;
            }
            for (k, nl) in new_lines.iter().enumerate() {
                let ln = new_start + k;
                items.push(FileChangeItem {
                    seq,
                    kind: ChangeKind::Added,
                    line_start: ln,
                    line_end: ln,
                    splice_start: ln.saturating_sub(1),
                    splice_remove: 1,
                    restore_lines: Vec::new(),
                    preview: format!("+ line {:<4} {}", ln, format_line_preview(nl)),
                });
                seq += 1;
            }
        }
    }
    items
}

/// Parses human/AI selection specs like `"3"`, `"1,3"`, `"2-5"`, `"1, 3-4"`, or `"all"`.
pub fn parse_selection_spec(spec: &str, max_val: usize) -> Result<Vec<usize>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.eq_ignore_ascii_case("all") || trimmed == "*" {
        return Ok((1..=max_val).collect());
    }
    let mut out = Vec::new();
    for token in trimmed.split([',', ' ']).filter(|t| !t.is_empty()) {
        if let Some((a, b)) = token.split_once('-') {
            let start: usize = a
                .trim()
                .parse()
                .map_err(|_| format!("Invalid range start '{a}'"))?;
            let end: usize = b
                .trim()
                .parse()
                .map_err(|_| format!("Invalid range end '{b}'"))?;
            if start == 0 || end == 0 || start > end || end > max_val {
                return Err(format!("Range '{token}' out of bounds (valid: 1..={max_val})"));
            }
            for n in start..=end {
                if !out.contains(&n) {
                    out.push(n);
                }
            }
        } else {
            let n: usize = token
                .parse()
                .map_err(|_| format!("Invalid selection '{token}' (use numbers like 3, 1,3, 1-3, or all)"))?;
            if n == 0 || n > max_val {
                return Err(format!("Selection {n} out of bounds (valid: 1..={max_val})"));
            }
            if !out.contains(&n) {
                out.push(n);
            }
        }
    }
    Ok(out)
}

/// Applies selected `FileChangeItem`s to file content (bottom-up so line indices never shift).
pub fn apply_selected_change_items(content: &str, selected: &[&FileChangeItem]) -> String {
    let eol = if content.contains("\r\n") { "\r\n" } else { "\n" };
    let had_trailing_nl = content.ends_with('\n');
    let mut lines: Vec<String> = content.lines().map(String::from).collect();

    let mut ordered: Vec<&FileChangeItem> = selected.to_vec();
    ordered.sort_by(|a, b| {
        b.splice_start
            .cmp(&a.splice_start)
            .then_with(|| b.seq.cmp(&a.seq))
    });

    for item in ordered {
        let start = item.splice_start.min(lines.len());
        let end = (start + item.splice_remove).min(lines.len());
        lines.splice(start..end, item.restore_lines.iter().cloned());
    }

    if lines.is_empty() {
        return String::new();
    }
    let mut out = lines.join(eol);
    if had_trailing_nl {
        out.push_str(eol);
    }
    out
}

/// Lists line-level changes in `file_path` vs Shadow Git checkpoint (human & AI friendly).
pub fn list_file_changes_in(
    home: &Path,
    root: &Path,
    rev: Option<&str>,
    file_path: &Path,
) -> Result<(PathBuf, String, Vec<FileChangeItem>), String> {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let shadow_dir = shadow_git_dir_for(home, &canonical);
    if !shadow_dir.join("HEAD").is_file() || !shadow_has_head(&shadow_dir) {
        return Err(format!(
            "No shadow checkpoints recorded yet for {}.",
            canonical.display()
        ));
    }
    let target_rev = rev.unwrap_or("HEAD");
    if target_rev.starts_with('-') {
        return Err(format!("Invalid shadow revision '{target_rev}'"));
    }

    let rel = relativize_under(&canonical, file_path)?;
    let rel_str = rel.to_string_lossy().to_string();
    let in_rev = Command::new("git")
        .arg("--git-dir")
        .arg(&shadow_dir)
        .args(["cat-file", "-e", &format!("{target_rev}:{rel_str}")])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !in_rev {
        return Err(format!(
            "'{rel_str}' is a newly created file since checkpoint {target_rev}. Use `tapy undo {rel_str}` to remove it, or `tapy checkpoint` first to track line edits."
        ));
    }

    let short_sha = Command::new("git")
        .arg("--git-dir")
        .arg(&shadow_dir)
        .args(["rev-parse", "--short", target_rev])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| target_rev.to_string());

    let out = shadow_git_cmd(&shadow_dir, &canonical)
        .args(["diff", "-U0", target_rev, "--"])
        .arg(&rel)
        .output()
        .map_err(|e| format!("shadow git diff failed: {e}"))?;
    let diff_text = String::from_utf8_lossy(&out.stdout).to_string();
    let items = parse_unified_diff_items(&diff_text);
    Ok((canonical.join(&rel), short_sha, items))
}

/// Formats the clean numbered change list shared by humans (`-p`) and AI agents (`-p --dry-run`).
pub fn format_file_changes_list(
    file_label: &str,
    short_sha: &str,
    items: &[FileChangeItem],
) -> String {
    let mut out = format!(
        "\x1b[1;36mtapy undo\x1b[0m · \x1b[1m{file_label}\x1b[0m \x1b[2m(vs checkpoint {short_sha})\x1b[0m\n\n"
    );
    if items.is_empty() {
        out.push_str("  No line changes since last checkpoint.\n");
        return out;
    }
    for (idx, item) in items.iter().enumerate() {
        let color = match item.kind {
            ChangeKind::Added => "\x1b[32m",
            ChangeKind::Deleted => "\x1b[31m",
            ChangeKind::Modified => "\x1b[33m",
        };
        out.push_str(&format!(
            "  \x1b[1m[{:>2}]\x1b[0m  {color}{}\x1b[0m\n",
            idx + 1,
            item.preview
        ));
    }
    out
}

/// Non-interactive or interactive human- & AI-friendly line undo (zero vim / zero patch failures).
/// - `pick_spec`: selects by 1-based item numbers (`[1]`, `[2]`, ...) e.g. `"3"`, `"1,3"`, `"1-3"`, `"all"`
/// - `lines_spec`: selects directly by current file line numbers e.g. `"5"`, `"5,10-13"`
pub fn partial_undo_file_in(
    home: &Path,
    root: &Path,
    rev: Option<&str>,
    file_path: &Path,
    pick_spec: Option<&str>,
    lines_spec: Option<&str>,
    dry_run: bool,
) -> Result<String, String> {
    let (full_path, short_sha, items) = list_file_changes_in(home, root, rev, file_path)?;
    let display_name = file_path.display().to_string();

    if items.is_empty() {
        return Ok(format!(
            "No line changes in {display_name} since checkpoint {short_sha}."
        ));
    }

    let selected_indices: Vec<usize> = if let Some(lspec) = lines_spec {
        let max_line = items
            .iter()
            .map(|it| it.line_end.max(it.line_start))
            .max()
            .unwrap_or(1)
            .max(1);
        let wanted = parse_selection_spec(lspec, max_line)?;
        let idxs: Vec<usize> = items
            .iter()
            .enumerate()
            .filter(|(_, it)| {
                wanted
                    .iter()
                    .any(|&ln| ln >= it.line_start && ln <= it.line_end)
            })
            .map(|(i, _)| i)
            .collect();
        if idxs.is_empty() {
            return Err(format!(
                "No changed lines matched --lines {lspec} in {display_name}. Run `tapy undo {display_name} -p --dry-run` to see changed line numbers."
            ));
        }
        idxs
    } else if let Some(pspec) = pick_spec {
        parse_selection_spec(pspec, items.len())?
            .into_iter()
            .map(|n| n - 1)
            .collect()
    } else if dry_run {
        return Ok(format_file_changes_list(&display_name, &short_sha, &items));
    } else {
        // Human-friendly interactive numbered picker (no vim, no cryptic patch syntax!).
        print!("{}", format_file_changes_list(&display_name, &short_sha, &items));
        eprint!("\nUndo which? (e.g. 3, 1,3, 1-3, all, or Enter to cancel): ");
        let _ = io::stderr().flush();
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .map_err(|e| format!("failed reading input: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("q") || trimmed.eq_ignore_ascii_case("cancel") {
            return Ok("Undo cancelled.".to_string());
        }
        parse_selection_spec(trimmed, items.len())?
            .into_iter()
            .map(|n| n - 1)
            .collect()
    };

    if selected_indices.is_empty() {
        return Ok("Nothing selected — file unchanged.".to_string());
    }

    let selected: Vec<&FileChangeItem> = selected_indices.iter().map(|&i| &items[i]).collect();
    if dry_run {
        let list: Vec<String> = selected.iter().map(|it| format!("  {}", it.preview)).collect();
        return Ok(format!(
            "[dry-run] Would undo {} change(s) in {display_name} (keeping all other edits):\n{}",
            selected.len(),
            list.join("\n")
        ));
    }

    let current = fs::read_to_string(&full_path)
        .map_err(|e| format!("failed reading {}: {e}", full_path.display()))?;
    let updated = apply_selected_change_items(&current, &selected);
    fs::write(&full_path, updated.as_bytes())
        .map_err(|e| format!("failed writing {}: {e}", full_path.display()))?;

    let _ = append_audit_in(
        home,
        AuditInput {
            source: "undo",
            target: &full_path.display().to_string(),
            action: "shadow_partial_undo",
            tier: SafetyTier::Mutate,
            decision: "allowed",
            payload: &format!("{} change(s) vs {short_sha}", selected.len()),
            reason: "",
            duration_ms: 0,
            undo_id: None,
        },
    );

    Ok(format!(
        "Undid {} change(s) in {display_name} (kept all other edits)",
        selected.len()
    ))
}

/// Restores either a single file or the entire project back to a shadow checkpoint using native Git.
/// Never touches `.git/` or ignored build caches.
pub fn restore_shadow_in(
    home: &Path,
    root: &Path,
    rev: Option<&str>,
    file_filter: Option<&Path>,
    dry_run: bool,
) -> Result<String, String> {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let shadow_dir = shadow_git_dir_for(home, &canonical);
    if !shadow_dir.join("HEAD").is_file() || !shadow_has_head(&shadow_dir) {
        return Err(format!(
            "No shadow checkpoints recorded yet for {}.",
            canonical.display()
        ));
    }

    let target_rev = rev.unwrap_or("HEAD");
    if target_rev.starts_with('-') {
        return Err(format!("Invalid shadow revision '{target_rev}'"));
    }

    // Verify revision resolves cleanly inside the shadow repo.
    let rev_out = Command::new("git")
        .arg("--git-dir")
        .arg(&shadow_dir)
        .args(["rev-parse", "--short", target_rev])
        .output()
        .map_err(|e| format!("shadow git rev-parse failed: {e}"))?;
    if !rev_out.status.success() {
        return Err(format!("Shadow checkpoint '{target_rev}' not found."));
    }
    let short_sha = String::from_utf8_lossy(&rev_out.stdout).trim().to_string();

    if let Some(fp) = file_filter {
        let rel = relativize_under(&canonical, fp)?;
        let rel_str = rel.to_string_lossy().to_string();
        // Check if file existed in target_rev.
        let in_rev = Command::new("git")
            .arg("--git-dir")
            .arg(&shadow_dir)
            .args(["cat-file", "-e", &format!("{target_rev}:{rel_str}")])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

        if dry_run {
            return Ok(if in_rev {
                format!(
                    "[dry-run] Would restore {} from shadow checkpoint {short_sha}",
                    rel.display()
                )
            } else {
                format!(
                    "[dry-run] Would remove {} (did not exist at shadow checkpoint {short_sha})",
                    rel.display()
                )
            });
        }

        if in_rev {
            let out = shadow_git_cmd(&shadow_dir, &canonical)
                .args(["checkout", target_rev, "--"])
                .arg(&rel)
                .output()
                .map_err(|e| format!("shadow git checkout failed: {e}"))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!("shadow git checkout failed: {stderr}"));
            }
        } else {
            let full = canonical.join(&rel);
            if full.is_file() {
                fs::remove_file(&full)
                    .map_err(|e| format!("failed removing {}: {e}", full.display()))?;
            }
        }

        let _ = append_audit_in(
            home,
            AuditInput {
                source: "undo",
                target: &canonical.join(&rel).display().to_string(),
                action: "shadow_restore_file",
                tier: SafetyTier::Mutate,
                decision: "allowed",
                payload: &short_sha,
                reason: "",
                duration_ms: 0,
                undo_id: None,
            },
        );
        return Ok(format!(
            "Restored {} from shadow checkpoint {short_sha}",
            rel.display()
        ));
    }

    // Full project restore to target_rev:
    let dirty = shadow_dirty_files_in(home, &canonical);
    let untracked: Vec<String> = dirty
        .iter()
        .filter_map(|l| l.strip_prefix("?? ").map(|s| s.trim().to_string()))
        .filter(|rel| !rel.is_empty() && rel != ".git" && !rel.starts_with(".git/"))
        .collect();

    if dry_run {
        return Ok(format!(
            "[dry-run] Would restore {} to shadow checkpoint {short_sha} ({} dirty/untracked item(s))",
            canonical.display(),
            dirty.len()
        ));
    }

    // 1. Restore all tracked files in target_rev (skip checkout if target_rev is an empty-tree baseline).
    let has_tree_files = Command::new("git")
        .arg("--git-dir")
        .arg(&shadow_dir)
        .args(["ls-tree", "--name-only", target_rev])
        .output()
        .map(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty())
        .unwrap_or(false);
    if has_tree_files {
        let out = shadow_git_cmd(&shadow_dir, &canonical)
            .args(["checkout", target_rev, "--", "."])
            .output()
            .map_err(|e| format!("shadow git checkout failed: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("shadow git checkout failed: {stderr}"));
        }
    }

    // 2. Remove files that were tracked after target_rev (e.g. if restoring to HEAD~1) or untracked.
    if target_rev != "HEAD" {
        if let Ok(added_out) = Command::new("git")
            .arg("--git-dir")
            .arg(&shadow_dir)
            .args(["diff", "--name-only", "--diff-filter=A", target_rev, "HEAD"])
            .output()
        {
            for rel in String::from_utf8_lossy(&added_out.stdout).lines() {
                let rel = rel.trim();
                if !rel.is_empty() && rel != ".git" && !rel.starts_with(".git/") {
                    let full = canonical.join(rel);
                    if full.is_file() {
                        let _ = fs::remove_file(&full);
                    }
                }
            }
        }
    }
    for rel in &untracked {
        let full = canonical.join(rel);
        if full.is_file() {
            let _ = fs::remove_file(&full);
        }
    }

    let _ = append_audit_in(
        home,
        AuditInput {
            source: "undo",
            target: &canonical.display().to_string(),
            action: "shadow_restore_project",
            tier: SafetyTier::Mutate,
            decision: "allowed",
            payload: &short_sha,
            reason: "",
            duration_ms: 0,
            undo_id: None,
        },
    );

    Ok(format!(
        "Restored {} to shadow checkpoint {short_sha} (real .git untouched)",
        canonical.display()
    ))
}

/// Disables and deletes `~/.tapy/shadows/<hash>.git` for a project cleanly.
pub fn disable_shadow_in(home: &Path, root: &Path) -> Result<String, String> {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let shadow_dir = shadow_git_dir_for(home, &canonical);
    if shadow_dir.exists() {
        fs::remove_dir_all(&shadow_dir)
            .map_err(|e| format!("failed removing {}: {e}", shadow_dir.display()))?;
    }
    write_shadow_meta(home, &canonical, true)?;
    Ok(format!(
        "Disabled and removed shadow Git timeline for {} ({})",
        canonical.display(),
        shadow_dir.display()
    ))
}

/// Runs native `git gc` across all `~/.tapy/shadows/*.git` repos.
pub fn gc_all_shadows_in(home: &Path) -> usize {
    let dir = shadows_root(home);
    let Ok(entries) = fs::read_dir(&dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("git") && p.join("HEAD").is_file() {
            if let Ok(out) = Command::new("git")
                .arg("--git-dir")
                .arg(&p)
                .args(["gc", "--quiet"])
                .output()
            {
                if out.status.success() {
                    count += 1;
                }
            }
        }
    }
    count
}

/// CLI handler for `tapy checkpoint ["message"] [--dir PATH]`.
pub fn run_checkpoint_cmd(args: &[String]) {
    let dir = flag_value(args, "--dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let mut msg_parts: Vec<&str> = Vec::new();
    let mut skip_next = false;
    for a in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if a == "--dir" {
            skip_next = true;
            continue;
        }
        if a.starts_with('-') {
            continue;
        }
        msg_parts.push(a.as_str());
    }
    let message = msg_parts.join(" ");

    let root = match resolve_explicit_shadow_root(&dir) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("\x1b[1;31merror:\x1b[0m {err}");
            std::process::exit(1);
        }
    };

    match create_checkpoint_in(&tapy_home(), &root, &message, "manual") {
        Ok(Some(c)) => {
            println!(
                "\x1b[1;32m✓\x1b[0m Shadow checkpoint \x1b[1m{}\x1b[0m saved for {} — \"{}\" \x1b[2m(real .git untouched)\x1b[0m",
                c.short_sha,
                root.display(),
                c.message
            );
        }
        Ok(None) => {
            println!(
                "\x1b[2mNo changes since last shadow checkpoint in {} (working tree matches HEAD).\x1b[0m",
                root.display()
            );
        }
        Err(err) => {
            eprintln!("\x1b[1;31merror:\x1b[0m {err}");
            std::process::exit(1);
        }
    }
}

/// CLI handler for `tapy shadow [status|on|off|log|diff|restore [sha]] [--dir PATH]`.
pub fn run_shadow_cmd(args: &[String]) {
    let dir = flag_value(args, "--dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let sub = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(|s| s.as_str())
        .unwrap_or("status");

    let home = tapy_home();
    match sub {
        "on" | "init" | "enable" => {
            let root = match resolve_explicit_shadow_root(&dir) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                    std::process::exit(1);
                }
            };
            match create_checkpoint_in(&home, &root, "initial shadow baseline", "shadow-on") {
                Ok(Some(c)) => println!(
                    "\x1b[1;32m✓\x1b[0m Shadow Git enabled for {} (baseline \x1b[1m{}\x1b[0m · real .git untouched)",
                    root.display(),
                    c.short_sha
                ),
                Ok(None) => println!(
                    "\x1b[1;32m✓\x1b[0m Shadow Git already active for {} (no new changes)",
                    root.display()
                ),
                Err(err) => {
                    eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                    std::process::exit(1);
                }
            }
        }
        "off" | "disable" | "remove" => {
            let root = match resolve_explicit_shadow_root(&dir) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                    std::process::exit(1);
                }
            };
            match disable_shadow_in(&home, &root) {
                Ok(msg) => println!("\x1b[1;32m✓\x1b[0m {msg}"),
                Err(err) => {
                    eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                    std::process::exit(1);
                }
            }
        }
        "diff" => {
            let root = match resolve_explicit_shadow_root(&dir) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                    std::process::exit(1);
                }
            };
            let rev = args.iter().skip(1).find(|a| !a.starts_with('-')).map(|s| s.as_str());
            match shadow_diff_in(&home, &root, rev, None) {
                Ok(text) => println!("{text}"),
                Err(err) => {
                    eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                    std::process::exit(1);
                }
            }
        }
        "log" => {
            let status = match shadow_status_in(&home, &dir) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                    std::process::exit(1);
                }
            };
            println!(
                "\x1b[1;36mtapy shadow log\x1b[0m \x1b[2m· {} ({} checkpoints)\x1b[0m\n",
                status.root.display(),
                status.commits.len()
            );
            if status.commits.is_empty() {
                println!("  \x1b[2mNo shadow checkpoints yet. Run `tapy checkpoint` or let tapy auto-checkpoint on edits.\x1b[0m");
                return;
            }
            for c in &status.commits {
                println!("  \x1b[1;33m{}\x1b[0m  {}", c.short_sha, c.message);
            }
        }
        "restore" => {
            let root = match resolve_explicit_shadow_root(&dir) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                    std::process::exit(1);
                }
            };
            let dry_run = args.iter().any(|a| a == "--dry-run");
            let auto_yes = args.iter().any(|a| a == "-y" || a == "--yes");
            let rev = args.iter().skip(1).find(|a| !a.starts_with('-')).map(|s| s.as_str());
            if dry_run {
                match restore_shadow_in(&home, &root, rev, None, true) {
                    Ok(m) => println!("{m}"),
                    Err(e) => {
                        eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            if !auto_yes {
                let preview = restore_shadow_in(&home, &root, rev, None, true)
                    .unwrap_or_else(|_| "restore shadow checkpoint".into());
                eprintln!("\x1b[1;33m[tapy shadow]\x1b[0m {preview}");
                eprint!("Apply project restore? [y/N]: ");
                let _ = io::stderr().flush();
                let mut line = String::new();
                if io::stdin().read_line(&mut line).is_err()
                    || !matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
                {
                    println!("Cancelled.");
                    return;
                }
            }
            match restore_shadow_in(&home, &root, rev, None, false) {
                Ok(m) => println!("\x1b[1;32m✓\x1b[0m {m}"),
                Err(e) => {
                    eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                    std::process::exit(1);
                }
            }
        }
        _ => {
            let status = match shadow_status_in(&home, &dir) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                    std::process::exit(1);
                }
            };
            let state_badge = if status.disabled {
                "\x1b[33mDISABLED (explicit)\x1b[0m"
            } else if status.active {
                "\x1b[1;32mACTIVE (auto)\x1b[0m"
            } else {
                "\x1b[36mREADY (auto-inits on first edit or `tapy checkpoint`)\x1b[0m"
            };
            println!(
                "\x1b[1;36mtapy shadow\x1b[0m \x1b[2m· {}\x1b[0m\n",
                status.root.display()
            );
            println!("  State:       {state_badge}");
            println!("  Shadow dir:  {}", status.shadow_dir.display());
            println!("  Checkpoints: {}", status.commits.len());
            println!("  Changes now: {} file(s) since last checkpoint", status.dirty_files.len());
            if !status.dirty_files.is_empty() {
                for f in status.dirty_files.iter().take(10) {
                    println!("    {f}");
                }
            }
            if !status.commits.is_empty() {
                println!("\n  \x1b[1mRecent checkpoints:\x1b[0m");
                for c in status.commits.iter().take(5) {
                    println!("    \x1b[1;33m{}\x1b[0m  {}", c.short_sha, c.message);
                }
            }
            println!("\n\x1b[2mCommands: `tapy checkpoint \"msg\"` · `tapy undo --diff` · `tapy shadow off`\x1b[0m");
        }
    }
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::now_ms;

    #[test]
    fn shadow_git_tracks_manual_and_auto_edits_without_touching_real_git() {
        let base = env::temp_dir().join(format!("tapy_shadow_test_{}", now_ms()));
        let home = base.join("tapy_home");
        let project = base.join("my_app");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&project).unwrap();

        // Create a real project manifest + real .git repo to prove real .git stays 100% untouched.
        fs::write(project.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
        fs::write(project.join("main.rs"), "fn main() { println!(\"v1\"); }\n").unwrap();
        let _ = Command::new("git")
            .args(["init", "--quiet"])
            .arg(&project)
            .output();
        let _ = Command::new("git")
            .arg("-C")
            .arg(&project)
            .args(["config", "user.name", "Real User"])
            .output();
        let _ = Command::new("git")
            .arg("-C")
            .arg(&project)
            .args(["config", "user.email", "real@example.com"])
            .output();
        let _ = Command::new("git")
            .arg("-C")
            .arg(&project)
            .args(["add", "."])
            .output();
        let _ = Command::new("git")
            .arg("-C")
            .arg(&project)
            .args(["-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "real commit"])
            .output();

        let real_head_before = String::from_utf8_lossy(
            &Command::new("git")
                .arg("-C")
                .arg(&project)
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        // Auto-checkpoint detects project root lazily without user setup.
        let c1 = auto_checkpoint_for_path_in(&home, &project.join("main.rs"), "before edit", "test")
            .unwrap();
        assert!(!c1.short_sha.is_empty());

        // Simulate manual edit + arbitrary Bash-created file.
        fs::write(project.join("main.rs"), "fn main() { println!(\"manual v2\"); }\n").unwrap();
        fs::write(project.join("bash_created.txt"), "from bash\n").unwrap();

        // Shadow diff sees BOTH the manual edit and the newly created file!
        let diff = shadow_diff_in(&home, &project, None, None).unwrap();
        assert!(diff.contains("manual v2"));
        assert!(diff.contains("bash_created.txt"));

        // Real project .git is 100% untouched (same HEAD, no shadow commits, no extra dotfiles).
        let real_head_after = String::from_utf8_lossy(
            &Command::new("git")
                .arg("-C")
                .arg(&project)
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();
        assert_eq!(real_head_before, real_head_after);

        // Restore entire project back to c1 removes bash_created.txt and restores main.rs!
        let msg = restore_shadow_in(&home, &project, None, None, false).unwrap();
        assert!(msg.contains("Restored"));
        assert!(fs::read_to_string(project.join("main.rs"))
            .unwrap()
            .contains("v1"));
        assert!(!project.join("bash_created.txt").exists());

        // GC and clean disable work cleanly.
        assert_eq!(gc_all_shadows_in(&home), 1);
        let off = disable_shadow_in(&home, &project).unwrap();
        assert!(off.contains("Disabled"));
        assert!(is_shadow_disabled_in(&home, &project));
        assert!(resolve_auto_shadow_root_in(&home, &project.join("main.rs")).is_none());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn shadow_never_auto_enables_on_protected_roots() {
        assert!(is_forbidden_shadow_root(Path::new("/")));
        assert!(is_forbidden_shadow_root(Path::new("/tmp")));
    }

    #[test]
    fn partial_line_undo_removes_only_selected_lines_and_keeps_others() {
        let base = env::temp_dir().join(format!("tapy_partial_undo_{}", now_ms()));
        let home = base.join("tapy_home");
        let proj = base.join("proj");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&proj).unwrap();

        let file = proj.join("test.md");
        fs::write(&file, "hello again\nkeep_me\n").unwrap();
        create_checkpoint_in(&home, &proj, "baseline", "test").unwrap();

        // Add 3 lines & modify 1 line.
        fs::write(
            &file,
            "hello again\nfollow for more\nfefefe\nefffff\nkeep_me_edited\n",
        )
        .unwrap();

        // Undo ONLY `+efffff` (line 4) via --lines 4; all other additions & edits must stay!
        let msg = partial_undo_file_in(&home, &proj, None, &file, None, Some("4"), false).unwrap();
        assert!(msg.contains("Undid 1 change"));
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "hello again\nfollow for more\nfefefe\nkeep_me_edited\n"
        );

        // Now undo ALL remaining changes via --pick all -> restores exact original baseline!
        let msg2 =
            partial_undo_file_in(&home, &proj, None, &file, Some("all"), None, false).unwrap();
        assert!(msg2.contains("Undid"));
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            "hello again\nkeep_me\n"
        );

        let _ = fs::remove_dir_all(&base);
    }
}

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::model::{Target, TargetKind};
use crate::sniffers::folder::extract_package_scripts;

const IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".venv",
    "venv",
    "__pycache__",
    ".idea",
    ".vscode",
    ".cargo",
    "vendor",
];

const PROJECT_MARKERS: &[&str] = &[
    "Cargo.toml",
    "package.json",
    "pyproject.toml",
    "requirements.txt",
    "go.mod",
    "platformio.ini",
    "sketch.yaml",
    "docker-compose.yml",
    "docker-compose.yaml",
    ".git",
];

/// High-level semantic scope of where `tapy` was invoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextScope {
    /// A parent directory holding multiple independent projects (e.g. `~/WSpace`).
    Workspace { child_projects: usize },
    /// Inside a single project (possibly invoked from a deeply nested subfolder like `src-tauri/src`).
    Project { name: String },
    /// Standalone folder with no recognized project markers.
    Standalone,
}

impl ContextScope {
    pub fn label(&self) -> &'static str {
        match self {
            ContextScope::Workspace { .. } => "workspace",
            ContextScope::Project { .. } => "project",
            ContextScope::Standalone => "folder",
        }
    }
}

/// Resolved environment profile for the current invocation.
#[derive(Debug, Clone)]
pub struct ResolvedContext {
    pub invoked_dir: PathBuf,
    pub root: PathBuf,
    pub scope: ContextScope,
    pub stack: Vec<String>,
    pub scripts: Vec<String>,
    pub has_media: bool,
}

impl ResolvedContext {
    /// Relative path from `root` to `invoked_dir`, if invoked from a nested subfolder.
    pub fn invoked_subdir(&self) -> Option<String> {
        if self.invoked_dir == self.root {
            return None;
        }
        self.invoked_dir
            .strip_prefix(&self.root)
            .ok()
            .map(|p| p.display().to_string())
            .filter(|s| !s.is_empty())
    }
}

/// Resolves whether `start_dir` is a multi-project workspace, inside a project (walking upward
/// to find the true project root), or a standalone folder, and extracts its unified tech stack.
pub fn resolve_context(start_dir: &Path) -> ResolvedContext {
    let invoked = start_dir
        .canonicalize()
        .unwrap_or_else(|_| start_dir.to_path_buf());

    // 1. If the directory itself is NOT a Git repo and holds 3+ child project folders, treat it as a Workspace root.
    let direct_children = count_child_projects(&invoked);
    if !invoked.join(".git").exists() && direct_children >= 3 {
        return ResolvedContext {
            invoked_dir: invoked.clone(),
            root: invoked,
            scope: ContextScope::Workspace {
                child_projects: direct_children,
            },
            stack: Vec::new(),
            scripts: Vec::new(),
            has_media: false,
        };
    }

    // 2. Otherwise walk upward to locate the true project root (stopping before `$HOME` or a workspace root).
    let home = env::var_os("HOME").map(PathBuf::from);
    let mut best_project_root: Option<PathBuf> = None;
    let mut cursor = Some(invoked.as_path());
    let mut climbed = 0usize;

    while let Some(dir) = cursor {
        if climbed > 8 {
            break;
        }
        if let Some(ref h) = home {
            if dir == h.as_path() {
                break;
            }
        }
        if climbed > 0 && !dir.join(".git").exists() && count_child_projects(dir) >= 3 {
            // Reached a parent multi-project workspace (e.g. WSpace) — stop climbing.
            break;
        }

        let has_git = dir.join(".git").exists();
        let has_manifest = has_project_manifest(dir);
        if has_git || has_manifest {
            best_project_root = Some(dir.to_path_buf());
            if has_git {
                // `.git` is the authoritative project boundary.
                break;
            }
        }

        cursor = dir.parent();
        climbed += 1;
    }

    if let Some(proj_root) = best_project_root {
        let name = proj_root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("project")
            .to_string();
        let (stack, scripts, has_media) = detect_project_stack(&proj_root);
        ResolvedContext {
            invoked_dir: invoked,
            root: proj_root,
            scope: ContextScope::Project { name },
            stack,
            scripts,
            has_media,
        }
    } else {
        let (stack, scripts, has_media) = detect_project_stack(&invoked);
        ResolvedContext {
            invoked_dir: invoked.clone(),
            root: invoked,
            scope: ContextScope::Standalone,
            stack,
            scripts,
            has_media,
        }
    }
}

pub fn count_child_projects(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || IGNORED_DIRS.contains(&name.as_str()) {
            continue;
        }
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let path = entry.path();
        if PROJECT_MARKERS.iter().any(|m| path.join(m).exists()) {
            count += 1;
        }
    }
    count
}

fn has_project_manifest(dir: &Path) -> bool {
    PROJECT_MARKERS
        .iter()
        .filter(|m| **m != ".git")
        .any(|m| dir.join(m).exists())
        || has_ino_file(dir)
}

fn has_ino_file(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    rd.flatten().any(|e| {
        e.file_name()
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(".ino")
    })
}

/// Inspects the project root (+ 1 level of key subdirs like `src-tauri`, `backend`, `frontend`, `web`, `api`)
/// to produce a unified tech stack list and primary runnable scripts.
fn detect_project_stack(root: &Path) -> (Vec<String>, Vec<String>, bool) {
    let mut stack = BTreeSet::new();
    let mut scripts = Vec::new();
    let mut has_media = false;

    let mut dirs_to_check = vec![root.to_path_buf()];
    if let Ok(rd) = fs::read_dir(root) {
        for entry in rd.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                if fname == "src-tauri" {
                    stack.insert("Tauri".to_string());
                }
                if !fname.starts_with('.') && !IGNORED_DIRS.contains(&fname.as_str()) {
                    dirs_to_check.push(entry.path());
                }
            }
        }
    }

    for dir in dirs_to_check.into_iter().take(16) {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_string();
            let lower = fname.to_ascii_lowercase();
            let path = entry.path();

            match lower.as_str() {
                "cargo.toml" => {
                    stack.insert("Rust".to_string());
                    if let Ok(raw) = fs::read_to_string(&path) {
                        if raw.contains("tauri") {
                            stack.insert("Tauri".to_string());
                        }
                        if raw.contains("tokio") {
                            stack.insert("Tokio".to_string());
                        }
                        if raw.contains("rusqlite") || raw.contains("sqlite") {
                            stack.insert("SQLite".to_string());
                        }
                        if raw.contains("sqlx") || raw.contains("postgres") {
                            stack.insert("Postgres".to_string());
                        }
                    }
                }
                "package.json" => {
                    stack.insert("Node".to_string());
                    if let Ok(raw) = fs::read_to_string(&path) {
                        if raw.contains("\"react\"") {
                            stack.insert("React".to_string());
                        }
                        if raw.contains("\"next\"") {
                            stack.insert("Next.js".to_string());
                        }
                        if raw.contains("\"vite\"") {
                            stack.insert("Vite".to_string());
                        }
                        if raw.contains("\"typescript\"") {
                            stack.insert("TypeScript".to_string());
                        }
                        if raw.contains("@tauri-apps") {
                            stack.insert("Tauri".to_string());
                        }
                        if raw.contains("\"electron\"") {
                            stack.insert("Electron".to_string());
                        }
                    }
                    if scripts.is_empty() && dir == root {
                        scripts = extract_package_scripts(&path);
                    }
                }
                "tsconfig.json" => {
                    stack.insert("TypeScript".to_string());
                }
                "pyproject.toml" | "requirements.txt" => {
                    stack.insert("Python".to_string());
                    if let Ok(raw) = fs::read_to_string(&path) {
                        let low = raw.to_ascii_lowercase();
                        if low.contains("fastapi") {
                            stack.insert("FastAPI".to_string());
                        }
                        if low.contains("django") {
                            stack.insert("Django".to_string());
                        }
                        if low.contains("flask") {
                            stack.insert("Flask".to_string());
                        }
                        if low.contains("psycopg") || low.contains("asyncpg") {
                            stack.insert("Postgres".to_string());
                        }
                    }
                }
                "go.mod" => {
                    stack.insert("Go".to_string());
                }
                "dockerfile" | "docker-compose.yml" | "docker-compose.yaml" | "compose.yml" => {
                    stack.insert("Docker".to_string());
                }
                "platformio.ini" | "sketch.yaml" => {
                    stack.insert("Arduino".to_string());
                }
                ".env" | ".env.local" => {
                    if let Ok(raw) = fs::read_to_string(&path) {
                        let up = raw.to_ascii_uppercase();
                        if up.contains("POSTGRES") {
                            stack.insert("Postgres".to_string());
                        }
                        if up.contains("REDIS") {
                            stack.insert("Redis".to_string());
                        }
                    }
                }
                _ => {
                    if lower.ends_with(".ino") {
                        stack.insert("Arduino".to_string());
                    } else if lower.ends_with(".db")
                        || lower.ends_with(".sqlite")
                        || lower.ends_with(".sqlite3")
                    {
                        stack.insert("SQLite".to_string());
                    } else if (lower.contains("openapi") || lower.contains("swagger"))
                        && (lower.ends_with(".json")
                            || lower.ends_with(".yaml")
                            || lower.ends_with(".yml"))
                    {
                        stack.insert("OpenAPI".to_string());
                    } else if lower.ends_with(".mp4")
                        || lower.ends_with(".mov")
                        || lower.ends_with(".mkv")
                        || lower.ends_with(".mp3")
                        || lower.ends_with(".wav")
                    {
                        has_media = true;
                    }
                }
            }
        }
    }

    (stack.into_iter().collect(), scripts, has_media)
}

/// Filters raw sniffed targets so only context-relevant targets are shown by default.
/// Returns `(kept_targets, hidden_count)`.
pub fn filter_targets_for_context(
    resolved: &ResolvedContext,
    targets: Vec<Target>,
) -> (Vec<Target>, usize) {
    let mut kept = Vec::new();
    let mut hidden = 0usize;

    // Pre-compute context signals from discovered non-CLI targets + stack.
    let stack_has = |name: &str| {
        resolved
            .stack
            .iter()
            .any(|s| s.eq_ignore_ascii_case(name))
    };
    let has_git = targets.iter().any(|t| t.kind == TargetKind::Git);
    let has_db_sqlite = stack_has("SQLite")
        || targets
            .iter()
            .any(|t| t.kind == TargetKind::Database && t.uri.contains("sqlite"));
    let has_db_postgres = stack_has("Postgres")
        || targets
            .iter()
            .any(|t| t.kind == TargetKind::Database && t.uri.contains("postgres"));
    let has_api = stack_has("OpenAPI") || targets.iter().any(|t| t.kind == TargetKind::Api);
    let has_docker =
        stack_has("Docker") || targets.iter().any(|t| t.kind == TargetKind::Container);
    let has_hardware =
        stack_has("Arduino") || targets.iter().any(|t| t.kind == TargetKind::Hardware);

    for target in targets {
        let keep = match &resolved.scope {
            ContextScope::Workspace { .. } => {
                // In a multi-project workspace root, keep the Workspace card + live services/hardware/apps,
                // hiding the flood of nested per-project manifests and generic PATH CLIs.
                matches!(
                    target.kind,
                    TargetKind::Workspace
                        | TargetKind::Api
                        | TargetKind::Hardware
                        | TargetKind::Browser
                        | TargetKind::App
                        | TargetKind::Mcp
                )
            }
            ContextScope::Project { .. } | ContextScope::Standalone => match target.kind {
                TargetKind::Cli => is_cli_relevant(
                    &target.name,
                    &resolved.scope,
                    &resolved.stack,
                    resolved.has_media,
                    has_git,
                    has_db_sqlite,
                    has_db_postgres,
                    has_api,
                    has_docker,
                    has_hardware,
                ),
                _ => true,
            },
        };

        if keep {
            kept.push(target);
        } else {
            hidden += 1;
        }
    }

    (kept, hidden)
}

#[allow(clippy::too_many_arguments)]
fn is_cli_relevant(
    cli_name: &str,
    scope: &ContextScope,
    stack: &[String],
    has_media: bool,
    has_git: bool,
    has_sqlite: bool,
    has_postgres: bool,
    has_api: bool,
    has_docker: bool,
    has_hardware: bool,
) -> bool {
    let stack_has = |needle: &str| stack.iter().any(|s| s.eq_ignore_ascii_case(needle));
    match cli_name {
        "git" => has_git || matches!(scope, ContextScope::Project { .. }),
        "cargo" => stack_has("Rust"),
        "node" => stack_has("Node"),
        "python3" => stack_has("Python"),
        "go" => stack_has("Go"),
        "docker" => has_docker,
        "sqlite3" => has_sqlite,
        "psql" => has_postgres,
        "arduino-cli" => has_hardware,
        "curl" | "jq" => has_api,
        "ffmpeg" => has_media,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("tapy_ctx_{label}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resolves_nested_subfolder_up_to_true_project_root_and_stops_at_workspace() {
        let ws = make_temp("ws");
        // Create 3 sibling projects so `ws` is recognized as a Workspace
        for name in ["proj-a", "proj-b", "proj-c"] {
            let p = ws.join(name);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("package.json"), format!(r#"{{"name":"{name}"}}"#)).unwrap();
        }
        // Make proj-a a composite Node + Rust + Tauri project with deep nested dir
        let nested = ws.join("proj-a/src-tauri/src");
        fs::create_dir_all(&nested).unwrap();
        fs::write(
            ws.join("proj-a/src-tauri/Cargo.toml"),
            "[package]\nname = \"proj-a\"\n[dependencies]\ntauri = \"2\"\n",
        )
        .unwrap();

        let resolved = resolve_context(&nested);
        assert_eq!(resolved.root, ws.join("proj-a").canonicalize().unwrap());
        assert_eq!(resolved.invoked_subdir().as_deref(), Some("src-tauri/src"));
        assert!(resolved.stack.iter().any(|s| s == "Rust"));
        assert!(resolved.stack.iter().any(|s| s == "Tauri"));
        assert!(resolved.stack.iter().any(|s| s == "Node"));

        // Workspace root itself resolves as ContextScope::Workspace
        let ws_resolved = resolve_context(&ws);
        assert!(matches!(ws_resolved.scope, ContextScope::Workspace { .. }));

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn filters_irrelevant_clis_for_rust_project() {
        let resolved = ResolvedContext {
            invoked_dir: PathBuf::from("/tmp/demo"),
            root: PathBuf::from("/tmp/demo"),
            scope: ContextScope::Project {
                name: "demo".into(),
            },
            stack: vec!["Rust".into()],
            scripts: vec![],
            has_media: false,
        };

        let make_cli = |name: &str| Target {
            uri: format!("cli://{name}"),
            kind: TargetKind::Cli,
            scope: crate::model::TargetScope::Global,
            name: name.into(),
            summary: String::new(),
            source_sniffer: "cli",
            confidence: crate::model::Confidence::Hint,
            hints: vec![],
        };

        let raw = vec![
            make_cli("cargo"),
            make_cli("git"),
            make_cli("ffmpeg"),
            make_cli("psql"),
            make_cli("docker"),
        ];
        let (kept, hidden) = filter_targets_for_context(&resolved, raw);
        let names: Vec<&str> = kept.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["cargo", "git"]);
        assert_eq!(hidden, 3);
    }
}

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use crate::model::{Confidence, Target, TargetKind, TargetScope};
use crate::sniffers::Sniffer;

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
    "docker-compose.yml",
    "docker-compose.yaml",
    ".git",
];

/// Fast, bounded **breadth-first** filesystem sniffer that inspects a directory tree
/// without letting one deep subfolder starve sibling projects.
/// Also auto-detects multi-project workspaces (like `~/WSpace`) and emits a `workspace://` target.
pub struct FolderSniffer {
    pub max_depth: usize,
    pub max_entries: usize,
    /// When true on a multi-project workspace root, emits only the Workspace card without flooding nested manifests.
    pub workspace_summary_only: bool,
}

impl Default for FolderSniffer {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_entries: 2000,
            workspace_summary_only: false,
        }
    }
}

impl Sniffer for FolderSniffer {
    fn name(&self) -> &'static str {
        "folder"
    }

    fn sniff(&self, root: &Path) -> Vec<Target> {
        let mut targets = Vec::new();
        let mut seen_uris = BTreeSet::new();
        let mut csv_count = 0usize;
        let mut log_count = 0usize;
        let mut visited = 0usize;

        // Detect multi-project workspace (no `.git` at root, 3+ immediate child project folders)
        let child_project_count = count_child_projects(root);
        let is_multi_project_workspace = !root.join(".git").exists() && child_project_count >= 3;
        if is_multi_project_workspace {
            let ws_uri = format!("workspace://{}", root.display());
            seen_uris.insert(ws_uri.clone());
            targets.push(Target {
                uri: ws_uri,
                kind: TargetKind::Workspace,
                name: format!(
                    "Workspace: {} ({child_project_count} detected projects)",
                    root.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("workspace")
                ),
                summary: format!(
                    "Multi-project workspace — run `tapy radar`, `tapy find <q>`, or `tapy bloat`"
                ),
                source_sniffer: "folder",
                scope: TargetScope::Local,
                confidence: Confidence::High,
                hints: vec![
                    format!("projects:{child_project_count}"),
                    "radar".into(),
                    "find".into(),
                    "bloat".into(),
                ],
            });
            if self.workspace_summary_only {
                return targets;
            }
        }

        // Breadth-first traversal so every sibling folder is seen fairly.
        // In multi-project workspace mode, cap depth to 2 to keep context tight and fast.
        let effective_max_depth = if is_multi_project_workspace {
            2
        } else {
            self.max_depth
        };

        let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
        queue.push_back((root.to_path_buf(), 0));

        while let Some((dir, depth)) = queue.pop_front() {
            if depth > effective_max_depth || visited >= self.max_entries {
                break;
            }
            let entries = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(_) => continue,
            };

            let mut subdirs: Vec<PathBuf> = Vec::new();
            for entry in entries.flatten() {
                if visited >= self.max_entries {
                    break;
                }
                visited += 1;

                let path = entry.path();
                let file_name = entry.file_name();
                let name_str = file_name.to_string_lossy();

                let file_type = match entry.file_type() {
                    Ok(ft) => ft,
                    Err(_) => continue,
                };

                if file_type.is_dir() {
                    if depth < effective_max_depth
                        && !IGNORED_DIRS.contains(&name_str.as_ref())
                        && !name_str.starts_with('.')
                    {
                        subdirs.push(path);
                    }
                    continue;
                }

                if !file_type.is_file() {
                    continue;
                }

                self.classify_file(
                    root,
                    &path,
                    &name_str,
                    &mut targets,
                    &mut seen_uris,
                    &mut csv_count,
                    &mut log_count,
                );
            }

            subdirs.sort();
            for sub in subdirs {
                queue.push_back((sub, depth + 1));
            }
        }

        if csv_count > 0 {
            targets.push(Target {
                uri: format!("data://csv/{}", root.display()),
                kind: TargetKind::Data,
                name: format!("{csv_count} CSV file(s)"),
                summary: "Tabular data files ready for querying".to_string(),
                source_sniffer: "folder",
                scope: TargetScope::Local,
                confidence: Confidence::Medium,
                hints: vec!["tabular".into()],
            });
        }

        if log_count > 0 {
            targets.push(Target {
                uri: format!("data://logs/{}", root.display()),
                kind: TargetKind::Data,
                name: format!("{log_count} log file(s)"),
                summary: "Local log files ready for error inspection".to_string(),
                source_sniffer: "folder",
                scope: TargetScope::Local,
                confidence: Confidence::Hint,
                hints: vec!["logs".into()],
            });
        }

        targets
    }
}

fn count_child_projects(root: &Path) -> usize {
    let Ok(entries) = fs::read_dir(root) else {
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

impl FolderSniffer {
    #[allow(clippy::too_many_arguments)]
    fn classify_file(
        &self,
        root: &Path,
        path: &Path,
        file_name: &str,
        targets: &mut Vec<Target>,
        seen_uris: &mut BTreeSet<String>,
        csv_count: &mut usize,
        log_count: &mut usize,
    ) {
        let lower = file_name.to_ascii_lowercase();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .display()
            .to_string();

        // 1. Embedded databases (SQLite, DuckDB)
        if lower.ends_with(".db")
            || lower.ends_with(".sqlite")
            || lower.ends_with(".sqlite3")
            || lower.ends_with(".duckdb")
        {
            let engine = if lower.ends_with(".duckdb") {
                "duckdb"
            } else {
                "sqlite"
            };
            let uri = format!("db://{engine}://{}", path.display());
            if seen_uris.insert(uri.clone()) {
                let size_kb = fs::metadata(path).map(|m| m.len() / 1024).unwrap_or(0);
                targets.push(Target {
                    uri,
                    kind: TargetKind::Database,
                    name: rel,
                    summary: format!("Local {engine} database ({size_kb} KB)"),
                    source_sniffer: "folder",
                scope: TargetScope::Local,
                    confidence: Confidence::High,
                    hints: vec![engine.into(), "read-only-default".into()],
                });
            }
            return;
        }

        // 2. API specs (OpenAPI / Swagger / GraphQL)
        if lower.contains("openapi")
            && (lower.ends_with(".json") || lower.ends_with(".yaml") || lower.ends_with(".yml"))
            || lower.contains("swagger")
                && (lower.ends_with(".json") || lower.ends_with(".yaml") || lower.ends_with(".yml"))
            || lower.ends_with(".graphql")
            || lower.ends_with(".gql")
        {
            let uri = format!("api://spec/{}", path.display());
            if seen_uris.insert(uri.clone()) {
                let kind_label = if lower.ends_with(".graphql") || lower.ends_with(".gql") {
                    "GraphQL schema"
                } else {
                    "OpenAPI/Swagger spec"
                };
                targets.push(Target {
                    uri,
                    kind: TargetKind::Api,
                    name: rel,
                    summary: format!("{kind_label} — endpoints auto-introspectable"),
                    source_sniffer: "folder",
                scope: TargetScope::Local,
                    confidence: Confidence::High,
                    hints: vec!["schema".into()],
                });
            }
            return;
        }

        // 2b. Edge / PaaS deploy manifests (Vercel, Fly.io, Cloudflare Workers)
        if matches!(
            lower.as_str(),
            "vercel.json" | "fly.toml" | "wrangler.toml" | "wrangler.json" | "wrangler.jsonc"
        ) {
            let (uri, label) = if lower == "vercel.json" {
                ("vercel://".to_string(), "Vercel project")
            } else if lower == "fly.toml" {
                ("fly://".to_string(), "Fly.io app")
            } else {
                ("cf://".to_string(), "Cloudflare Worker / Pages")
            };
            if seen_uris.insert(uri.clone()) {
                targets.push(Target {
                    uri,
                    kind: TargetKind::Api,
                    name: format!("{label} ({rel})"),
                    summary: format!("{label} detected via {rel} — inspect deployments & logs"),
                    source_sniffer: "folder",
                scope: TargetScope::Local,
                    confidence: Confidence::High,
                    hints: vec!["deploy".into(), lower.clone()],
                });
            }
            return;
        }

        // 3. Arduino / Hardware / IoT firmware projects
        if lower.ends_with(".ino") || lower == "platformio.ini" || lower == "sketch.yaml" {
            let uri = format!("hardware://sketch/{}", path.display());
            if seen_uris.insert(uri.clone()) {
                let mut hints = vec!["arduino".into()];
                if lower == "platformio.ini" {
                    hints.push("platformio".into());
                }
                targets.push(Target {
                    uri,
                    kind: TargetKind::Hardware,
                    name: rel,
                    summary: "Embedded / Arduino sketch detected".to_string(),
                    source_sniffer: "folder",
                scope: TargetScope::Local,
                    confidence: Confidence::High,
                    hints,
                });
            }
            return;
        }

        // 4. Docker / Container stacks
        if lower == "docker-compose.yml"
            || lower == "docker-compose.yaml"
            || lower == "compose.yml"
            || lower == "compose.yaml"
            || lower == "dockerfile"
        {
            let uri = format!("container://{}", path.display());
            if seen_uris.insert(uri.clone()) {
                targets.push(Target {
                    uri,
                    kind: TargetKind::Container,
                    name: rel,
                    summary: "Container / service stack definition".to_string(),
                    source_sniffer: "folder",
                scope: TargetScope::Local,
                    confidence: Confidence::Medium,
                    hints: vec!["docker".into()],
                });
            }
            return;
        }

        // 5. Project manifests (Rust, Node/TS, Python, Go)
        match lower.as_str() {
            "cargo.toml" => {
                let uri = format!("project://rust/{}", path.display());
                if seen_uris.insert(uri.clone()) {
                    let pkg = extract_toml_field(path, "name").unwrap_or_else(|| rel.clone());
                    targets.push(Target {
                        uri,
                        kind: TargetKind::Project,
                        name: format!("Rust: {pkg}"),
                        summary: format!("Cargo project at {rel}"),
                        source_sniffer: "folder",
                scope: TargetScope::Local,
                        confidence: Confidence::High,
                        hints: vec!["cargo".into(), "rust".into()],
                    });
                }
                return;
            }
            "package.json" => {
                let uri = format!("project://node/{}", path.display());
                if seen_uris.insert(uri.clone()) {
                    let pkg =
                        extract_json_string_field(path, "name").unwrap_or_else(|| rel.clone());
                    let scripts = extract_package_scripts(path);
                    let mut hints = vec!["node".into()];
                    if !scripts.is_empty() {
                        hints.push(format!("scripts: {}", scripts.join("/")));
                    }
                    targets.push(Target {
                        uri,
                        kind: TargetKind::Project,
                        name: format!("Node: {pkg}"),
                        summary: format!("JavaScript/TypeScript project at {rel}"),
                        source_sniffer: "folder",
                scope: TargetScope::Local,
                        confidence: Confidence::High,
                        hints,
                    });
                }
                return;
            }
            "pyproject.toml" | "requirements.txt" => {
                let parent = path.parent().unwrap_or(root);
                let uri = format!("project://python/{}", parent.display());
                if seen_uris.insert(uri.clone()) {
                    targets.push(Target {
                        uri,
                        kind: TargetKind::Project,
                        name: format!("Python: {rel}"),
                        summary: "Python project environment".to_string(),
                        source_sniffer: "folder",
                scope: TargetScope::Local,
                        confidence: Confidence::High,
                        hints: vec!["python".into()],
                    });
                }
                return;
            }
            "go.mod" => {
                let uri = format!("project://go/{}", path.display());
                if seen_uris.insert(uri.clone()) {
                    targets.push(Target {
                        uri,
                        kind: TargetKind::Project,
                        name: format!("Go: {rel}"),
                        summary: "Go module".to_string(),
                        source_sniffer: "folder",
                scope: TargetScope::Local,
                        confidence: Confidence::High,
                        hints: vec!["go".into()],
                    });
                }
                return;
            }
            ".env" | ".env.local" => {
                self.inspect_env_file(path, &rel, targets, seen_uris);
                return;
            }
            _ => {}
        }

        if lower.ends_with(".csv") {
            *csv_count += 1;
        } else if lower.ends_with(".log") {
            *log_count += 1;
        }
    }

    fn inspect_env_file(
        &self,
        path: &Path,
        rel: &str,
        targets: &mut Vec<Target>,
        seen_uris: &mut BTreeSet<String>,
    ) {
        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => return,
        };

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, val)) = line.split_once('=') else {
                continue;
            };
            let key_up = key.trim().to_ascii_uppercase();
            let val_clean = val.trim().trim_matches('"').trim_matches('\'');

            if key_up.contains("DATABASE_URL")
                || key_up.contains("POSTGRES")
                || key_up.contains("MYSQL")
                || key_up.contains("REDIS_URL")
                || key_up.contains("MONGO")
            {
                let scheme = val_clean.split("://").next().unwrap_or("db");
                let uri = format!("env://{rel}#{key_up}");
                if seen_uris.insert(uri.clone()) {
                    targets.push(Target {
                        uri,
                        kind: TargetKind::Database,
                        name: format!("{key_up} (in {rel})"),
                        summary: format!("Database connection configured ({scheme}://***)"),
                        source_sniffer: "folder",
                scope: TargetScope::Local,
                        confidence: Confidence::Medium,
                        hints: vec!["env-ref".into(), "secret-redacted".into()],
                    });
                }
            } else if (key_up.ends_with("_API_URL") || key_up == "API_URL" || key_up == "BASE_URL")
                && val_clean.starts_with("http")
            {
                let uri = format!("env://{rel}#{key_up}");
                if seen_uris.insert(uri.clone()) {
                    targets.push(Target {
                        uri,
                        kind: TargetKind::Api,
                        name: format!("{key_up} (in {rel})"),
                        summary: format!("API endpoint configured ({})", sanitize_url(val_clean)),
                        source_sniffer: "folder",
                scope: TargetScope::Local,
                        confidence: Confidence::Medium,
                        hints: vec!["env-ref".into()],
                    });
                }
            }
        }
    }
}

fn sanitize_url(url: &str) -> String {
    if let Some((scheme, rest)) = url.split_once("://") {
        if let Some((_, host_part)) = rest.split_once('@') {
            return format!("{scheme}://***@{host_part}");
        }
    }
    url.to_string()
}

pub fn extract_toml_field(path: &Path, key: &str) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    for line in content.lines().take(30) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(key) {
            let rest = rest.trim_start();
            if let Some(val) = rest.strip_prefix('=') {
                let cleaned = val.trim().trim_matches('"').trim_matches('\'');
                if !cleaned.is_empty() {
                    return Some(cleaned.to_string());
                }
            }
        }
    }
    None
}

pub fn extract_json_string_field(path: &Path, key: &str) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    let needle = format!("\"{key}\"");
    let pos = content.find(&needle)?;
    let after = &content[pos + needle.len()..];
    let colon = after.find(':')?;
    let val_area = after[colon + 1..].trim_start();
    let stripped = val_area.strip_prefix('"')?;
    let end = stripped.find('"')?;
    Some(stripped[..end].to_string())
}

pub fn extract_package_scripts(path: &Path) -> Vec<String> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    let Some(pos) = content.find("\"scripts\"") else {
        return Vec::new();
    };
    let after = &content[pos..];
    let Some(open) = after.find('{') else {
        return Vec::new();
    };
    let block = &after[open + 1..];
    let Some(close) = block.find('}') else {
        return Vec::new();
    };
    let mut scripts = Vec::new();
    for line in block[..close].lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix('"') {
            if let Some(end) = rest.find('"') {
                scripts.push(rest[..end].to_string());
                if scripts.len() >= 4 {
                    break;
                }
            }
        }
    }
    scripts
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("tapy_test_{label}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detects_db_arduino_api_node_and_redacts_env() {
        let dir = make_temp_dir("folder");
        fs::write(dir.join("sales.sqlite"), b"dummy").unwrap();
        fs::write(dir.join("blink.ino"), b"void setup() {}").unwrap();
        fs::write(dir.join("openapi.yaml"), b"openapi: 3.0.0").unwrap();
        fs::write(
            dir.join("package.json"),
            r#"{"name": "demo-web", "scripts": {"dev": "vite", "build": "vite build"}}"#,
        )
        .unwrap();
        fs::write(
            dir.join(".env"),
            "DATABASE_URL=postgres://admin:supersecret@localhost:5432/prod\n",
        )
        .unwrap();

        let sniffer = FolderSniffer::default();
        let targets = sniffer.sniff(&dir);

        assert!(targets
            .iter()
            .any(|t| t.kind == TargetKind::Database && t.name == "sales.sqlite"));
        assert!(targets
            .iter()
            .any(|t| t.kind == TargetKind::Hardware && t.name == "blink.ino"));
        assert!(targets
            .iter()
            .any(|t| t.kind == TargetKind::Api && t.name == "openapi.yaml"));
        assert!(targets
            .iter()
            .any(|t| t.kind == TargetKind::Project && t.name == "Node: demo-web"));

        let env_db = targets
            .iter()
            .find(|t| t.name.contains("DATABASE_URL"))
            .expect("should detect DATABASE_URL from .env");
        assert!(!env_db.summary.contains("supersecret"));

        let _ = fs::remove_dir_all(&dir);
    }
}

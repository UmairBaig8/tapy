use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};
use crate::sniffers::folder::extract_package_scripts;

/// Project & filesystem driver for `project://...` and `fs://...` targets.
/// Supports root-jailed `list`, `read`, `scripts`, `run_script`, and safe `write`.
pub struct ProjectDriver;

impl TargetDriver for ProjectDriver {
    fn name(&self) -> &'static str {
        "project"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("project://") || uri.starts_with("fs://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let root = resolve_root(uri)?;
        let entries = list_dir_entries(&root, 30)?;
        let scripts = discover_runnable_scripts(&root);

        let mut details = format!(
            "Root: {}\nTop-level entries:\n{}\n",
            root.display(),
            entries.join("\n")
        );
        if !scripts.is_empty() {
            details.push_str(&format!("\nRunnable scripts: {}\n", scripts.join(", ")));
        }

        for candidate in ["Cargo.toml", "package.json", "pyproject.toml", "README.md"] {
            let p = root.join(candidate);
            if p.is_file() {
                if let Ok(text) = fs::read_to_string(&p) {
                    details.push_str(&format!(
                        "\n--- {candidate} ---\n{}\n",
                        truncate(&text, 900)
                    ));
                    break;
                }
            }
        }

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary: format!(
                "Project directory at {} ({} top-level entries)",
                root.display(),
                entries.len()
            ),
            capabilities: vec![
                "list [rel_dir] (read) — list files inside project root".into(),
                "read <rel_file> (read) — read a file inside project root".into(),
                "scripts (read) — list runnable project scripts".into(),
                "run_script <name> (mutate) — run a project script (pnpm/npm/cargo/make)".into(),
                "write <rel_file> ::: <content> (mutate) — write a file inside project root".into(),
            ],
            details: truncate(&details, 3000),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        match req.action.trim().to_ascii_lowercase().as_str() {
            "list" | "ls" | "read" | "cat" | "scripts" => SafetyTier::Read,
            "run_script" | "run" | "write" => SafetyTier::Mutate,
            _ => SafetyTier::Mutate,
        }
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let root = resolve_root(&req.uri)?;
        let action = req.action.trim().to_ascii_lowercase();
        let target_rel = req.payload.trim();

        match action.as_str() {
            "list" | "ls" => {
                let dir = if target_rel.is_empty() {
                    root.clone()
                } else {
                    safe_join_existing(&root, target_rel)?
                };
                let entries = list_dir_entries(&dir, 60)?;
                Ok(ActionResult {
                    ok: true,
                    tier: SafetyTier::Read,
                    output: entries.join("\n"),
                })
            }
            "read" | "cat" => {
                if target_rel.is_empty() {
                    return Err("read requires a relative file path in payload".to_string());
                }
                let file_path = safe_join_existing(&root, target_rel)?;
                let content = fs::read_to_string(&file_path)
                    .map_err(|e| format!("failed reading {}: {e}", file_path.display()))?;
                Ok(ActionResult {
                    ok: true,
                    tier: SafetyTier::Read,
                    output: truncate(&content, 4000),
                })
            }
            "scripts" => {
                let scripts = discover_runnable_scripts(&root);
                Ok(ActionResult {
                    ok: true,
                    tier: SafetyTier::Read,
                    output: if scripts.is_empty() {
                        "(no runnable scripts discovered)".to_string()
                    } else {
                        scripts.join("\n")
                    },
                })
            }
            "run_script" | "run" => {
                if target_rel.is_empty() {
                    return Err(
                        "run_script requires a script name in payload (e.g. test, check, build)"
                            .to_string(),
                    );
                }
                let (ok, output) = execute_project_script(&root, target_rel)?;
                Ok(ActionResult {
                    ok,
                    tier: SafetyTier::Mutate,
                    output: truncate(&output, 4000),
                })
            }
            "write" => {
                let (rel_path, content) = parse_write_payload(&req.payload)?;
                let dest = safe_join_writable(&root, &rel_path)?;
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("cannot create parent dirs: {e}"))?;
                }
                fs::write(&dest, content.as_bytes())
                    .map_err(|e| format!("failed writing {}: {e}", dest.display()))?;
                Ok(ActionResult {
                    ok: true,
                    tier: SafetyTier::Mutate,
                    output: format!("Wrote {} bytes to {}", content.len(), rel_path),
                })
            }
            other => Err(format!(
                "Unsupported project action '{other}' (supported: list, read, scripts, run_script, write)"
            )),
        }
    }
}

fn discover_runnable_scripts(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let pkg = root.join("package.json");
    if pkg.is_file() {
        let pm = detect_node_pm(root);
        for s in extract_package_scripts(&pkg) {
            out.push(format!("{s} ({pm} run {s})"));
        }
    }
    if root.join("Cargo.toml").is_file() {
        out.push("check (cargo check)".into());
        out.push("test (cargo test)".into());
        out.push("build (cargo build)".into());
    }
    if root.join("pyproject.toml").is_file() || root.join("requirements.txt").is_file() {
        out.push("pytest (pytest)".into());
    }
    out
}

fn detect_node_pm(root: &Path) -> &'static str {
    if root.join("pnpm-lock.yaml").exists() {
        "pnpm"
    } else if root.join("bun.lockb").exists() || root.join("bun.lock").exists() {
        "bun"
    } else if root.join("yarn.lock").exists() {
        "yarn"
    } else {
        "npm"
    }
}

fn execute_project_script(root: &Path, script_name: &str) -> Result<(bool, String), String> {
    let name = script_name.trim();
    if name.contains(';') || name.contains('|') || name.contains('&') || name.contains('`') {
        return Err("Script name contains disallowed shell characters".to_string());
    }

    let pkg = root.join("package.json");
    let cargo = root.join("Cargo.toml");

    let mut cmd = if pkg.is_file() && extract_package_scripts(&pkg).iter().any(|s| s == name) {
        let pm = detect_node_pm(root);
        let mut c = Command::new(pm);
        c.args(["run", name]);
        c
    } else if cargo.is_file() && matches!(name, "check" | "test" | "build" | "fmt" | "clippy") {
        let mut c = Command::new("cargo");
        c.arg(name);
        c
    } else if name == "pytest"
        && (root.join("pyproject.toml").is_file() || root.join("requirements.txt").is_file())
    {
        Command::new("pytest")
    } else {
        return Err(format!(
            "Script '{name}' not declared in this project. Run `scripts` first to see available scripts."
        ));
    };

    let out = cmd
        .current_dir(root)
        .output()
        .map_err(|e| format!("failed running script '{name}': {e}"))?;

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
        combined = format!("(exited with status {})", out.status);
    }
    Ok((out.status.success(), combined))
}

/// Resolves the canonical destination path for a `project://` or `fs://` `write` action
/// so pre-mutation undo snapshots target the exact file `ProjectDriver::act` will create or modify.
pub fn resolve_write_target(uri: &str, payload: &str) -> Option<PathBuf> {
    let root = resolve_root(uri).ok()?;
    let (rel_path, _) = parse_write_payload(payload).ok()?;
    safe_join_writable(&root, &rel_path).ok()
}

pub fn parse_write_payload(payload: &str) -> Result<(String, String), String> {
    if let Some((path, content)) = payload.split_once(":::") {
        let p = path.trim().to_string();
        if !p.is_empty() {
            return Ok((p, content.trim_start_matches(' ').to_string()));
        }
    }
    if let Some((first_line, rest)) = payload.split_once('\n') {
        let p = first_line.trim().to_string();
        if !p.is_empty() {
            return Ok((p, rest.to_string()));
        }
    }
    Err("write payload must be `<rel_path> ::: <content>` or `<rel_path>\\n<content>`".to_string())
}

fn resolve_root(uri: &str) -> Result<PathBuf, String> {
    let raw_path = if let Some(rest) = uri.strip_prefix("fs://") {
        rest
    } else if let Some(rest) = uri.strip_prefix("project://") {
        rest.split_once('/')
            .map(|(_, p)| p)
            .ok_or_else(|| format!("Invalid project URI: {uri}"))?
    } else {
        return Err(format!("Unsupported URI: {uri}"));
    };

    let p = PathBuf::from(raw_path);
    let dir = if p.is_file() {
        p.parent().unwrap_or(Path::new(".")).to_path_buf()
    } else {
        p
    };
    dir.canonicalize()
        .map_err(|e| format!("Cannot access path '{}': {e}", dir.display()))
}

fn safe_join_existing(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let candidate = root
        .join(rel)
        .canonicalize()
        .map_err(|e| format!("{rel}: {e}"))?;
    if !candidate.starts_with(root) {
        return Err(format!(
            "Path traversal blocked: '{rel}' escapes project root"
        ));
    }
    Ok(candidate)
}

fn safe_join_writable(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return Err(format!("Absolute paths are not allowed: '{rel}'"));
    }
    let mut normalized = root.to_path_buf();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(part) => {
                if part == ".git" {
                    return Err("Refusing to write inside .git/".to_string());
                }
                normalized.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "Path traversal blocked: '{rel}' escapes project root"
                ));
            }
        }
    }
    if normalized == root {
        return Err("Target file path cannot be the project root itself".to_string());
    }
    Ok(normalized)
}

fn list_dir_entries(dir: &Path, limit: usize) -> Result<Vec<String>, String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
    let mut items = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if matches!(name.as_str(), ".git" | "node_modules" | "target" | ".DS_Store") {
            continue;
        }
        let suffix = if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            "/"
        } else {
            ""
        };
        items.push(format!("{name}{suffix}"));
    }
    items.sort();
    items.truncate(limit);
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn enforces_safe_write_and_blocks_traversal() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("tapy_proj_write_{nanos}"));
        fs::create_dir_all(&dir).unwrap();

        assert!(safe_join_writable(&dir, "../escape.txt").is_err());
        assert!(safe_join_writable(&dir, ".git/config").is_err());

        let (p, c) = parse_write_payload("notes/hello.txt ::: hi tapy").unwrap();
        assert_eq!(p, "notes/hello.txt");
        assert_eq!(c, "hi tapy");

        let resolved =
            resolve_write_target(&format!("fs://{}", dir.display()), "new.txt ::: hello").unwrap();
        assert_eq!(resolved, dir.canonicalize().unwrap().join("new.txt"));
        assert!(resolve_write_target(&format!("fs://{}", dir.display()), "../bad.txt ::: x").is_none());

        let drv = ProjectDriver;
        let req = ActionRequest {
            uri: format!("fs://{}", dir.display()),
            action: "write".into(),
            payload: "notes/hello.txt ::: hi tapy".into(),
        };
        assert_eq!(drv.classify_safety(&req), SafetyTier::Mutate);
        let res = drv.act(&req).unwrap();
        assert!(res.ok);
        assert_eq!(
            fs::read_to_string(dir.join("notes/hello.txt")).unwrap(),
            "hi tapy"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

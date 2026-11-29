use std::path::Path;

use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};
use crate::workspace::{
    clean_cache_dir, format_bloat_text, format_bytes, format_radar_text, format_search_text,
    scan_workspace, scan_workspace_cached, search_workspace,
};

/// Multi-project workspace driver for `workspace://<dir>` targets.
/// Lets the LLM (or CLI) run radar, cross-project search, bloat analysis, and safe cache cleanup.
pub struct WorkspaceDriver;

impl TargetDriver for WorkspaceDriver {
    fn name(&self) -> &'static str {
        "workspace"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("workspace://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let root_str = extract_ws_root(uri)?;
        let root = Path::new(root_str);
        if !root.is_dir() {
            return Err(format!("Workspace directory not found: {root_str}"));
        }

        let scan = scan_workspace(root, false);
        let dirty_count = scan
            .projects
            .iter()
            .filter(|p| {
                p.git
                    .as_ref()
                    .map(|g| g.dirty_count > 0 || g.ahead > 0)
                    .unwrap_or(false)
            })
            .count();

        let summary = format!(
            "Workspace at {root_str} with {} project folder(s) ({dirty_count} dirty/unpushed)",
            scan.projects.len()
        );
        let radar = format_radar_text(&scan, false);

        Ok(TargetIntrospection {
            uri: uri.to_string(),
            driver: self.name(),
            summary,
            capabilities: vec![
                "radar / dirty (read) — git status & stacks across all projects".into(),
                "find <query> (read) — search across all project names, stacks, manifests, READMEs"
                    .into(),
                "bloat (read) — measure reclaimable node_modules/target/.venv caches".into(),
                "clean <rel_cache_path> (destructive) — delete an allowlisted build cache".into(),
            ],
            details: truncate(&radar, 3200),
        })
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        match req.action.trim().to_ascii_lowercase().as_str() {
            "radar" | "dirty" | "find" | "search" | "bloat" => SafetyTier::Read,
            "clean" | "delete" => SafetyTier::Destructive,
            _ => SafetyTier::Mutate,
        }
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let root_str = extract_ws_root(&req.uri)?;
        let root = Path::new(root_str);
        let action = req.action.trim().to_ascii_lowercase();

        match action.as_str() {
            "radar" => {
                let scan = scan_workspace(root, false);
                Ok(ActionResult {
                    ok: true,
                    tier: SafetyTier::Read,
                    output: truncate(&format_radar_text(&scan, false), 4500),
                })
            }
            "dirty" => {
                let scan = scan_workspace(root, false);
                Ok(ActionResult {
                    ok: true,
                    tier: SafetyTier::Read,
                    output: truncate(&format_radar_text(&scan, true), 4500),
                })
            }
            "find" | "search" => {
                let query = req.payload.trim();
                if query.is_empty() {
                    return Err("find requires a search query in payload".to_string());
                }
                let (scan, _) = scan_workspace_cached(root, false);
                let hits = search_workspace(&scan, query);
                Ok(ActionResult {
                    ok: true,
                    tier: SafetyTier::Read,
                    output: truncate(&format_search_text(&scan, query, &hits), 4000),
                })
            }
            "bloat" => {
                let scan = scan_workspace(root, true);
                Ok(ActionResult {
                    ok: true,
                    tier: SafetyTier::Read,
                    output: truncate(&format_bloat_text(&scan, 20), 4000),
                })
            }
            "clean" => {
                let target = req.payload.trim();
                if target.is_empty() {
                    return Err("clean requires a relative cache path (e.g. devbox/node_modules)".to_string());
                }
                let freed = clean_cache_dir(root, target)?;
                Ok(ActionResult {
                    ok: true,
                    tier: SafetyTier::Destructive,
                    output: format!("Cleaned '{}' — freed {}.", target, format_bytes(freed)),
                })
            }
            other => Err(format!(
                "Unsupported workspace action '{other}' (supported: radar, dirty, find, bloat, clean)"
            )),
        }
    }
}

fn extract_ws_root(uri: &str) -> Result<&str, String> {
    uri.strip_prefix("workspace://")
        .filter(|p| !p.is_empty())
        .ok_or_else(|| format!("Invalid workspace URI: {uri}"))
}

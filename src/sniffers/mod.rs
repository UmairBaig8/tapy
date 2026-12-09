pub mod cli;
pub mod folder;
pub mod git;
pub mod hardware;
pub mod mcp;
pub mod ports;
pub mod window;

use std::path::Path;
use std::thread;
use std::time::Instant;

use crate::context::{filter_targets_for_context, resolve_context, ContextScope};
use crate::model::{ContextMap, SnifferReport, Target, TargetScope};

/// Every discovery source implements this single trait.
pub trait Sniffer: Sync {
    fn name(&self) -> &'static str;
    fn sniff(&self, root: &Path) -> Vec<Target>;
}

/// Optional filter to restrict discovery to folder-local or machine-global targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeFilter {
    All,
    Local,
    Global,
}

impl ScopeFilter {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" | "both" => Some(ScopeFilter::All),
            "local" | "dir" | "folder" => Some(ScopeFilter::Local),
            "global" | "machine" => Some(ScopeFilter::Global),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SniffOptions {
    pub folder: bool,
    pub git: bool,
    pub ports: bool,
    pub hardware: bool,
    pub mcp: bool,
    pub app: bool,
    pub cli: bool,
    pub scope: ScopeFilter,
    /// When `false` (default), hides unrelated CLIs and nested workspace noise.
    pub show_all: bool,
}

impl Default for SniffOptions {
    fn default() -> Self {
        Self {
            folder: true,
            git: true,
            ports: true,
            hardware: true,
            mcp: true,
            app: true,
            cli: true,
            scope: ScopeFilter::All,
            show_all: false,
        }
    }
}

/// Resolves the true project/workspace root, runs all enabled sniffers in parallel,
/// and applies context-relevance filtering unless `opts.show_all` is set.
pub fn sniff_all(start_dir: &Path, opts: SniffOptions) -> ContextMap {
    let started = Instant::now();
    let resolved = resolve_context(start_dir);
    let root = resolved.root.as_path();

    let is_workspace = matches!(resolved.scope, ContextScope::Workspace { .. });
    let folder_sniffer = folder::FolderSniffer {
        // In default workspace view, skip deep manifest walk (instant workspace card instead of 69 manifests)
        workspace_summary_only: is_workspace && !opts.show_all,
        ..folder::FolderSniffer::default()
    };
    let git_sniffer = git::GitSniffer;
    let ports_sniffer = ports::PortSniffer;
    let hardware_sniffer = hardware::HardwareSniffer;
    let mcp_sniffer = mcp::McpSniffer;
    let window_sniffer = window::WindowSniffer;
    let cli_sniffer = cli::CliSniffer;

    let include_local = opts.scope != ScopeFilter::Global;
    let include_global = opts.scope != ScopeFilter::Local;

    let mut active: Vec<&(dyn Sniffer + Sync)> = Vec::new();
    if opts.folder && include_local {
        active.push(&folder_sniffer);
    }
    if opts.git && include_local && !is_workspace {
        active.push(&git_sniffer);
    }
    if opts.ports && include_global {
        active.push(&ports_sniffer);
    }
    if opts.hardware && include_global {
        active.push(&hardware_sniffer);
    }
    if opts.mcp {
        active.push(&mcp_sniffer);
    }
    if opts.app && include_global {
        active.push(&window_sniffer);
    }
    if opts.cli && include_global && (!is_workspace || opts.show_all) {
        active.push(&cli_sniffer);
    }

    let results: Vec<(SnifferReport, Vec<Target>)> = thread::scope(|scope| {
        let handles: Vec<_> = active
            .into_iter()
            .map(|sniffer| {
                scope.spawn(move || {
                    let t0 = Instant::now();
                    let found_targets = sniffer.sniff(root);
                    let report = SnifferReport {
                        name: sniffer.name(),
                        elapsed: t0.elapsed(),
                        found: found_targets.len(),
                    };
                    (report, found_targets)
                })
            })
            .collect();

        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect()
    });

    let mut reports = Vec::with_capacity(results.len());
    let mut targets = Vec::new();
    for (mut report, mut list) in results {
        match opts.scope {
            ScopeFilter::Local => list.retain(|t| t.scope == TargetScope::Local),
            ScopeFilter::Global => list.retain(|t| t.scope == TargetScope::Global),
            ScopeFilter::All => {}
        }
        report.found = list.len();
        reports.push(report);
        targets.append(&mut list);
    }

    let (mut targets, hidden_count) = if opts.show_all {
        (targets, 0)
    } else {
        filter_targets_for_context(&resolved, targets)
    };

    // Sort deterministically: local before global, highest confidence first, then kind, then name.
    targets.sort_by(|a, b| {
        a.scope
            .cmp(&b.scope)
            .then_with(|| b.confidence.cmp(&a.confidence))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.name.cmp(&b.name))
    });

    ContextMap {
        root: resolved.root.display().to_string(),
        invoked_subdir: resolved.invoked_subdir(),
        scope: resolved.scope,
        stack: resolved.stack,
        scripts: resolved.scripts,
        total_elapsed: started.elapsed(),
        reports,
        targets,
        hidden_count,
    }
}

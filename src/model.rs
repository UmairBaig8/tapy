use std::fmt;
use std::time::Duration;

use crate::context::ContextScope;
use crate::json::escape_json_str;

/// Universal category of any "thing" tapy can sit beside and talk to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TargetKind {
    Workspace,
    Git,
    Database,
    Api,
    Project,
    Hardware,
    App,
    Mcp,
    Container,
    Cli,
    Browser,
    Data,
}

impl TargetKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            TargetKind::Workspace => "workspace",
            TargetKind::Git => "git",
            TargetKind::Database => "database",
            TargetKind::Api => "api",
            TargetKind::Project => "project",
            TargetKind::Hardware => "hardware",
            TargetKind::App => "app",
            TargetKind::Mcp => "mcp",
            TargetKind::Container => "container",
            TargetKind::Cli => "cli",
            TargetKind::Browser => "browser",
            TargetKind::Data => "data",
        }
    }

    pub fn icon(&self) -> &'static str {
        match self {
            TargetKind::Workspace => "WSP",
            TargetKind::Git => "GIT",
            TargetKind::Database => "DB",
            TargetKind::Api => "API",
            TargetKind::Project => "PRJ",
            TargetKind::Hardware => "HW",
            TargetKind::App => "APP",
            TargetKind::Mcp => "MCP",
            TargetKind::Container => "CTR",
            TargetKind::Cli => "CLI",
            TargetKind::Browser => "WEB",
            TargetKind::Data => "DAT",
        }
    }
}

impl fmt::Display for TargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How confident the sniffer is that this target is real and directly usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    Hint,
    Medium,
    High,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Confidence::Hint => "hint",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

/// A discovered talkable target in the user's current environment.
#[derive(Debug, Clone)]
pub struct Target {
    pub uri: String,
    pub kind: TargetKind,
    pub name: String,
    pub summary: String,
    pub source_sniffer: &'static str,
    pub confidence: Confidence,
    pub hints: Vec<String>,
}

/// Execution telemetry for an individual sniffer.
#[derive(Debug, Clone)]
pub struct SnifferReport {
    pub name: &'static str,
    pub elapsed: Duration,
    pub found: usize,
}

/// The complete snapshot of everything tapy discovered nearby, scoped to the true project/workspace root.
#[derive(Debug, Clone)]
pub struct ContextMap {
    pub root: String,
    pub invoked_subdir: Option<String>,
    pub scope: ContextScope,
    pub stack: Vec<String>,
    pub scripts: Vec<String>,
    pub total_elapsed: Duration,
    pub reports: Vec<SnifferReport>,
    pub targets: Vec<Target>,
    pub hidden_count: usize,
}

impl ContextMap {
    /// Resolves either an exact URI or a fuzzy target name/substring against discovered targets.
    pub fn resolve_uri(&self, query: &str) -> String {
        if query.contains("://") {
            return query.to_string();
        }
        let q = query.to_ascii_lowercase();
        if let Some(t) = self
            .targets
            .iter()
            .find(|t| t.name.to_ascii_lowercase() == q || t.uri.to_ascii_lowercase() == q)
        {
            return t.uri.clone();
        }
        if let Some(t) = self.targets.iter().find(|t| {
            t.name.to_ascii_lowercase().contains(&q) || t.uri.to_ascii_lowercase().contains(&q)
        }) {
            return t.uri.clone();
        }
        query.to_string()
    }

    /// Compact (~150-token) context prompt meant to be injected into an LLM
    /// so the agent can lazily bind targets only when the user mentions them.
    pub fn to_prompt_context(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "TAPY CONTEXT MAP (scope: {}, root: {}, sniffed in {:.1}ms)\n",
            self.scope.label(),
            self.root,
            self.total_elapsed.as_secs_f64() * 1000.0
        ));
        if let Some(ref sub) = self.invoked_subdir {
            out.push_str(&format!("Invoked from subfolder: {sub}\n"));
        }
        if !self.stack.is_empty() {
            out.push_str(&format!("Tech stack: {}\n", self.stack.join(", ")));
        }
        if !self.scripts.is_empty() {
            out.push_str(&format!("Scripts: {}\n", self.scripts.join(", ")));
        }
        if self.targets.is_empty() {
            out.push_str("No active targets detected nearby.\n");
            return out;
        }
        out.push_str("Relevant targets to lazily bind:\n");
        for target in &self.targets {
            out.push_str(&format!(
                "- [{}] {} ({}) — {}",
                target.kind.as_str(),
                target.name,
                target.uri,
                target.summary
            ));
            if !target.hints.is_empty() {
                out.push_str(&format!(" | hints: {}", target.hints.join(", ")));
            }
            out.push('\n');
        }
        out
    }

    /// Dependency-free JSON serialization for scripting and piping.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!("  \"scope\": \"{}\",\n", self.scope.label()));
        out.push_str(&format!("  \"root\": \"{}\",\n", escape_json_str(&self.root)));
        if let Some(ref sub) = self.invoked_subdir {
            out.push_str(&format!(
                "  \"invoked_subdir\": \"{}\",\n",
                escape_json_str(sub)
            ));
        }
        let stack_json: Vec<String> = self
            .stack
            .iter()
            .map(|s| format!("\"{}\"", escape_json_str(s)))
            .collect();
        out.push_str(&format!("  \"stack\": [{}],\n", stack_json.join(", ")));
        let scripts_json: Vec<String> = self
            .scripts
            .iter()
            .map(|s| format!("\"{}\"", escape_json_str(s)))
            .collect();
        out.push_str(&format!("  \"scripts\": [{}],\n", scripts_json.join(", ")));
        out.push_str(&format!("  \"hidden_count\": {},\n", self.hidden_count));
        out.push_str(&format!(
            "  \"elapsed_ms\": {:.2},\n",
            self.total_elapsed.as_secs_f64() * 1000.0
        ));
        out.push_str("  \"sniffers\": [\n");
        for (idx, r) in self.reports.iter().enumerate() {
            let comma = if idx + 1 == self.reports.len() { "" } else { "," };
            out.push_str(&format!(
                "    {{\"name\": \"{}\", \"elapsed_ms\": {:.2}, \"found\": {}}}{}\n",
                escape_json_str(r.name),
                r.elapsed.as_secs_f64() * 1000.0,
                r.found,
                comma
            ));
        }
        out.push_str("  ],\n");
        out.push_str("  \"targets\": [\n");
        for (idx, t) in self.targets.iter().enumerate() {
            let comma = if idx + 1 == self.targets.len() { "" } else { "," };
            let hints_json: Vec<String> = t
                .hints
                .iter()
                .map(|h| format!("\"{}\"", escape_json_str(h)))
                .collect();
            out.push_str(&format!(
                "    {{\"uri\": \"{}\", \"kind\": \"{}\", \"name\": \"{}\", \"summary\": \"{}\", \"sniffer\": \"{}\", \"confidence\": \"{}\", \"hints\": [{}]}}{}\n",
                escape_json_str(&t.uri),
                t.kind.as_str(),
                escape_json_str(&t.name),
                escape_json_str(&t.summary),
                escape_json_str(t.source_sniffer),
                t.confidence.as_str(),
                hints_json.join(", "),
                comma
            ));
        }
        out.push_str("  ]\n");
        out.push('}');
        out
    }
}

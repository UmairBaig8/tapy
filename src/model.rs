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

/// Whether a target belongs to the resolved folder/project or is ambient on the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TargetScope {
    Local,
    Global,
}

impl TargetScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            TargetScope::Local => "local",
            TargetScope::Global => "global",
        }
    }
}

/// A discovered talkable target in the user's current environment.
#[derive(Debug, Clone)]
pub struct Target {
    pub uri: String,
    pub kind: TargetKind,
    pub scope: TargetScope,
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
        if matches!(q.as_str(), "web" | "browser" | "cdp") {
            if let Some(t) = self.targets.iter().find(|t| t.kind == TargetKind::Browser) {
                return t.uri.clone();
            }
            return "web://127.0.0.1:9222".to_string();
        }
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
        let write_target = |out: &mut String, target: &Target| {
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
        };

        let local: Vec<&Target> = self
            .targets
            .iter()
            .filter(|t| t.scope == TargetScope::Local)
            .collect();
        let global: Vec<&Target> = self
            .targets
            .iter()
            .filter(|t| t.scope == TargetScope::Global)
            .collect();

        if !local.is_empty() {
            out.push_str("[LOCAL]\n");
            for target in local {
                write_target(&mut out, target);
            }
        }
        if !global.is_empty() {
            out.push_str("[GLOBAL]\n");
            for target in global {
                write_target(&mut out, target);
            }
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
                "    {{\"uri\": \"{}\", \"kind\": \"{}\", \"scope\": \"{}\", \"name\": \"{}\", \"summary\": \"{}\", \"sniffer\": \"{}\", \"confidence\": \"{}\", \"hints\": [{}]}}{}\n",
                escape_json_str(&t.uri),
                t.kind.as_str(),
                t.scope.as_str(),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_target(uri: &str, kind: TargetKind, scope: TargetScope, name: &str) -> Target {
        Target {
            uri: uri.into(),
            kind,
            scope,
            name: name.into(),
            summary: format!("{name} summary"),
            source_sniffer: "test",
            confidence: Confidence::High,
            hints: vec![],
        }
    }

    #[test]
    fn prompt_segregates_local_and_global_with_minimal_headers() {
        let ctx = ContextMap {
            root: "/tmp/demo".into(),
            invoked_subdir: None,
            scope: ContextScope::Project {
                name: "demo".into(),
            },
            stack: vec!["Rust".into()],
            scripts: vec![],
            total_elapsed: Duration::from_millis(5),
            reports: vec![],
            targets: vec![
                sample_target("git:///tmp/demo", TargetKind::Git, TargetScope::Local, "Git: demo"),
                sample_target("postgres://127.0.0.1:5432", TargetKind::Database, TargetScope::Global, "PostgreSQL (:5432)"),
            ],
            hidden_count: 0,
        };

        let prompt = ctx.to_prompt_context();
        let local_idx = prompt.find("[LOCAL]\n").expect("missing [LOCAL] header");
        let global_idx = prompt.find("[GLOBAL]\n").expect("missing [GLOBAL] header");
        assert!(local_idx < global_idx);
        assert!(prompt[local_idx..global_idx].contains("Git: demo"));
        assert!(prompt[global_idx..].contains("PostgreSQL (:5432)"));
        assert!(!prompt.contains("Relevant targets to lazily bind"));

        let json = ctx.to_json();
        assert!(json.contains("\"scope\": \"local\""));
        assert!(json.contains("\"scope\": \"global\""));
    }

    #[test]
    fn prompt_omits_empty_scope_section() {
        let ctx = ContextMap {
            root: "/tmp/empty".into(),
            invoked_subdir: None,
            scope: ContextScope::Standalone,
            stack: vec![],
            scripts: vec![],
            total_elapsed: Duration::from_millis(3),
            reports: vec![],
            targets: vec![sample_target(
                "app://com.apple.Terminal",
                TargetKind::App,
                TargetScope::Global,
                "Active App: Terminal",
            )],
            hidden_count: 0,
        };

        let prompt = ctx.to_prompt_context();
        assert!(!prompt.contains("[LOCAL]"));
        assert!(prompt.contains("[GLOBAL]\n"));
    }

    #[test]
    fn resolves_web_shorthand_even_inside_web_project() {
        let ctx = ContextMap {
            root: "/tmp/my-web-app".into(),
            invoked_subdir: None,
            scope: ContextScope::Project {
                name: "my-web-app".into(),
            },
            stack: vec![],
            scripts: vec![],
            total_elapsed: Duration::from_millis(2),
            reports: vec![],
            targets: vec![sample_target(
                "project:///tmp/my-web-app",
                TargetKind::Project,
                TargetScope::Local,
                "Project: my-web-app",
            )],
            hidden_count: 0,
        };
        assert_eq!(ctx.resolve_uri("web"), "web://127.0.0.1:9222");
        assert_eq!(ctx.resolve_uri("browser"), "web://127.0.0.1:9222");
        assert_eq!(ctx.resolve_uri("cdp"), "web://127.0.0.1:9222");
    }
}

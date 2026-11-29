pub mod app;
pub mod browser;
pub mod cli;
pub mod git;
pub mod http;
pub mod mcp_client;
pub mod project;
pub mod serial;
pub mod sqlite;
pub mod system;
pub mod workspace;

use std::fmt;
use std::io::{self, Write};

/// Universal 3-tier safety classification enforced across every driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SafetyTier {
    /// Non-mutating observation (`SELECT`, `GET`, `--help`, `git status`, `read`). Runs automatically.
    Read,
    /// State-changing operation (`INSERT`, `UPDATE`, `POST`, CLI writes). Requires `[y/N]` confirmation.
    Mutate,
    /// Irreversible or high-blast-radius operation (`DROP`, `DELETE`, `rm`, `clean`). Requires explicit `CONFIRM`.
    Destructive,
}

impl SafetyTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            SafetyTier::Read => "read",
            SafetyTier::Mutate => "mutate",
            SafetyTier::Destructive => "destructive",
        }
    }
}

impl fmt::Display for SafetyTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a driver discovers when lazily bound via `introspect()`.
#[derive(Debug, Clone)]
pub struct TargetIntrospection {
    pub uri: String,
    pub driver: &'static str,
    pub summary: String,
    pub capabilities: Vec<String>,
    pub details: String,
}

impl TargetIntrospection {
    pub fn format_for_llm(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "INTROSPECT {} (driver: {})\nSummary: {}\n",
            self.uri, self.driver, self.summary
        ));
        if !self.capabilities.is_empty() {
            out.push_str(&format!("Actions: {}\n", self.capabilities.join(" | ")));
        }
        if !self.details.is_empty() {
            out.push_str("Details:\n");
            out.push_str(&self.details);
            if !self.details.ends_with('\n') {
                out.push('\n');
            }
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct ActionRequest {
    pub uri: String,
    pub action: String,
    pub payload: String,
}

#[derive(Debug, Clone)]
pub struct ActionResult {
    pub ok: bool,
    pub tier: SafetyTier,
    pub output: String,
}

/// Core universal contract: every talkable target implements this single trait.
pub trait TargetDriver: Sync {
    fn name(&self) -> &'static str;
    fn can_handle(&self, uri: &str) -> bool;
    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String>;
    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier;
    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String>;
}

/// Policy controlling how `SafetyGate` responds to Mutate and Destructive actions.
#[derive(Debug, Clone, Copy)]
pub struct SafetyPolicy {
    pub auto_approve_mutate: bool,
    pub allow_destructive: bool,
    pub non_interactive: bool,
}

impl Default for SafetyPolicy {
    fn default() -> Self {
        Self {
            auto_approve_mutate: false,
            allow_destructive: false,
            non_interactive: false,
        }
    }
}

impl SafetyPolicy {
    pub fn approve(&self, tier: SafetyTier, req: &ActionRequest) -> Result<bool, String> {
        match tier {
            SafetyTier::Read => Ok(true),
            SafetyTier::Mutate => {
                if self.auto_approve_mutate {
                    return Ok(true);
                }
                if self.non_interactive {
                    return Err(format!(
                        "Blocked MUTATE action '{}' on {} in non-interactive mode (pass --yes to approve).",
                        req.action, req.uri
                    ));
                }
                eprintln!(
                    "\x1b[1;33m[confirm:mutate]\x1b[0m {} -> action='{}' payload='{}'",
                    req.uri,
                    req.action,
                    truncate(&req.payload, 140)
                );
                eprint!("Allow this action? [y/N]: ");
                let _ = io::stderr().flush();
                let mut line = String::new();
                io::stdin()
                    .read_line(&mut line)
                    .map_err(|e| format!("failed reading confirmation: {e}"))?;
                Ok(matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
            }
            SafetyTier::Destructive => {
                if self.allow_destructive {
                    return Ok(true);
                }
                if self.non_interactive {
                    return Err(format!(
                        "Blocked DESTRUCTIVE action '{}' on {} (requires explicit interactive CONFIRM).",
                        req.action, req.uri
                    ));
                }
                eprintln!(
                    "\x1b[1;31m[confirm:DESTRUCTIVE]\x1b[0m {} -> action='{}' payload='{}'",
                    req.uri,
                    req.action,
                    truncate(&req.payload, 140)
                );
                eprint!("Type CONFIRM to proceed (anything else cancels): ");
                let _ = io::stderr().flush();
                let mut line = String::new();
                io::stdin()
                    .read_line(&mut line)
                    .map_err(|e| format!("failed reading confirmation: {e}"))?;
                Ok(line.trim() == "CONFIRM")
            }
        }
    }
}

pub struct DriverRegistry {
    drivers: Vec<Box<dyn TargetDriver>>,
}

impl Default for DriverRegistry {
    fn default() -> Self {
        Self {
            drivers: vec![
                Box::new(workspace::WorkspaceDriver),
                Box::new(git::GitDriver),
                Box::new(sqlite::SqliteDriver),
                Box::new(http::HttpDriver),
                Box::new(browser::BrowserDriver),
                Box::new(serial::SerialDriver),
                Box::new(app::AppDriver),
                Box::new(system::SystemDriver),
                Box::new(mcp_client::McpClientDriver),
                Box::new(cli::CliDriver),
                Box::new(project::ProjectDriver),
            ],
        }
    }
}

impl DriverRegistry {
    pub fn find(&self, uri: &str) -> Option<&dyn TargetDriver> {
        self.drivers
            .iter()
            .find(|d| d.can_handle(uri))
            .map(|b| b.as_ref())
    }

    pub fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let driver = self
            .find(uri)
            .ok_or_else(|| format!("No built-in driver registered for URI '{uri}'"))?;
        driver.introspect(uri)
    }

    pub fn execute(&self, req: &ActionRequest, policy: SafetyPolicy) -> Result<ActionResult, String> {
        let driver = self
            .find(&req.uri)
            .ok_or_else(|| format!("No built-in driver registered for URI '{}'", req.uri))?;
        let tier = driver.classify_safety(req);
        let approved = policy.approve(tier, req)?;
        if !approved {
            return Ok(ActionResult {
                ok: false,
                tier,
                output: format!("Action cancelled by safety gate (tier: {tier})."),
            });
        }
        driver.act(req)
    }
}

pub fn truncate(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}...(truncated)")
    } else {
        head
    }
}

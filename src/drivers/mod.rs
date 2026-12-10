pub mod app;
pub mod apple;
pub mod aws;
pub mod browser;
pub mod cli;
pub mod custom;
pub mod deploy;
pub mod docker;
pub mod duckdb;
pub mod files;
pub mod git;
pub mod github;
pub mod http;
pub mod k8s;
pub mod mcp_client;
pub mod mqtt;
pub mod mysql;
pub mod net;
pub mod postgres;
pub mod proc;
pub mod project;
pub mod redis;
pub mod serial;
pub mod sqlite;
pub mod ssh;
pub mod system;
pub mod tailscale;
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
    fn display_name(&self) -> &str {
        self.name()
    }
    fn scheme_hint(&self) -> &str {
        ""
    }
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
        let mut drivers: Vec<Box<dyn TargetDriver>> = vec![
            Box::new(workspace::WorkspaceDriver),
            Box::new(git::GitDriver),
            Box::new(github::GithubDriver),
            Box::new(sqlite::SqliteDriver),
            Box::new(duckdb::DuckDbDriver),
            Box::new(postgres::PostgresDriver),
            Box::new(mysql::MysqlDriver),
            Box::new(redis::RedisDriver),
            Box::new(mqtt::MqttDriver),
            Box::new(docker::DockerDriver),
            Box::new(k8s::K8sDriver),
            Box::new(aws::AwsDriver),
            Box::new(deploy::DeployDriver),
            Box::new(tailscale::TailscaleDriver),
            Box::new(ssh::SshDriver),
            Box::new(proc::ProcDriver),
            Box::new(net::NetDriver),
            Box::new(files::FileDriver),
            Box::new(apple::AppleDriver),
            Box::new(http::HttpDriver),
            Box::new(browser::BrowserDriver),
            Box::new(serial::SerialDriver),
            Box::new(app::AppDriver),
            Box::new(system::SystemDriver),
            Box::new(mcp_client::McpClientDriver),
            Box::new(cli::CliDriver),
            Box::new(project::ProjectDriver),
        ];
        // Auto-load user-defined custom drivers from ~/.tapy/drivers/*.toml
        for custom_drv in custom::load_custom_drivers() {
            drivers.push(Box::new(custom_drv));
        }
        Self { drivers }
    }
}

/// Dry-run preview of a driver action before executing it.
#[derive(Debug, Clone)]
pub struct ActionPreview {
    pub uri: String,
    pub driver: String,
    pub action: String,
    pub payload: String,
    pub base_tier: SafetyTier,
    pub effective_tier: SafetyTier,
    pub policy_allowed: bool,
    pub policy_reason: String,
    pub gate_verdict: String,
    pub undo_strategy: String,
}

impl ActionPreview {
    pub fn format_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "[dry-run] driver={} · tier={}",
            self.driver, self.effective_tier
        ));
        if self.effective_tier != self.base_tier {
            out.push_str(&format!(" (escalated from {})", self.base_tier));
        }
        out.push('\n');
        out.push_str(&format!("  target:  {}\n", self.uri));
        out.push_str(&format!("  action:  {}\n", self.action));
        if !self.payload.trim().is_empty() {
            out.push_str(&format!(
                "  payload: {}\n",
                truncate(self.payload.trim(), 200)
            ));
        }
        if self.policy_allowed {
            out.push_str(&format!("  gate:    {}\n", self.gate_verdict));
        } else {
            out.push_str(&format!("  gate:    BLOCKED ({})\n", self.policy_reason));
        }
        out.push_str(&format!("  undo:    {}", self.undo_strategy));
        out
    }
}

impl DriverRegistry {
    pub fn list_drivers(&self) -> Vec<(String, &'static str, String)> {
        self.drivers
            .iter()
            .map(|d| {
                let kind = if d.name() == "custom" {
                    "custom"
                } else {
                    "built-in"
                };
                (
                    d.display_name().to_string(),
                    kind,
                    d.scheme_hint().to_string(),
                )
            })
            .collect()
    }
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

    /// Evaluates driver resolution, safety tier, unified `TapPolicy` (`~/.tapy/policy.toml` +
    /// repo-local `.tapy.toml`), interactive gate verdict, and undo strategy WITHOUT executing.
    pub fn preview(
        &self,
        req: &ActionRequest,
        policy: SafetyPolicy,
        project_dir: Option<&std::path::Path>,
    ) -> Result<ActionPreview, String> {
        let cwd_buf = std::env::current_dir().ok();
        let dir = project_dir.or(cwd_buf.as_deref());
        let tap_policy = crate::tap::load_effective_policy(dir);
        self.preview_with_tap_policy(req, policy, &tap_policy)
    }

    pub fn preview_with_tap_policy(
        &self,
        req: &ActionRequest,
        policy: SafetyPolicy,
        tap_policy: &crate::tap::TapPolicy,
    ) -> Result<ActionPreview, String> {
        let driver = self
            .find(&req.uri)
            .ok_or_else(|| format!("No built-in driver registered for URI '{}'", req.uri))?;
        let base_tier = driver.classify_safety(req);
        let (effective_tier, policy_allowed, policy_reason) =
            evaluate_driver_policy(driver.display_name(), req, base_tier, tap_policy, policy);

        let gate_verdict = if !policy_allowed {
            format!("BLOCKED: {policy_reason}")
        } else {
            match effective_tier {
                SafetyTier::Read => "auto-allow (read)".to_string(),
                SafetyTier::Mutate if policy.auto_approve_mutate => {
                    "auto-allow (mutate, -y / approve_mutate)".to_string()
                }
                SafetyTier::Mutate if policy.non_interactive => {
                    "BLOCKED in non-interactive mode (requires --yes / approve_mutate)".to_string()
                }
                SafetyTier::Mutate => "prompts [y/N] confirmation".to_string(),
                SafetyTier::Destructive if policy.allow_destructive => {
                    "allow (destructive, --allow-destructive)".to_string()
                }
                SafetyTier::Destructive if policy.non_interactive => {
                    "BLOCKED (destructive blocked in non-interactive / MCP mode)".to_string()
                }
                SafetyTier::Destructive => "prompts typing CONFIRM".to_string(),
            }
        };

        let effective_allowed = policy_allowed
            && !((effective_tier == SafetyTier::Mutate
                && policy.non_interactive
                && !policy.auto_approve_mutate)
                || (effective_tier == SafetyTier::Destructive
                    && policy.non_interactive
                    && !policy.allow_destructive));

        Ok(ActionPreview {
            uri: req.uri.clone(),
            driver: driver.display_name().to_string(),
            action: req.action.clone(),
            payload: req.payload.clone(),
            base_tier,
            effective_tier,
            policy_allowed: effective_allowed,
            policy_reason: if policy_allowed {
                gate_verdict.clone()
            } else {
                policy_reason
            },
            gate_verdict,
            undo_strategy: predict_undo_strategy(req, effective_tier),
        })
    }

    pub fn execute(&self, req: &ActionRequest, policy: SafetyPolicy) -> Result<ActionResult, String> {
        let cwd_buf = std::env::current_dir().ok();
        self.execute_in(req, policy, cwd_buf.as_deref())
    }

    pub fn execute_in(
        &self,
        req: &ActionRequest,
        policy: SafetyPolicy,
        project_dir: Option<&std::path::Path>,
    ) -> Result<ActionResult, String> {
        let tap_policy = crate::tap::load_effective_policy(project_dir);
        self.execute_with_tap_policy(req, policy, &tap_policy)
    }

    pub fn execute_with_tap_policy(
        &self,
        req: &ActionRequest,
        policy: SafetyPolicy,
        tap_policy: &crate::tap::TapPolicy,
    ) -> Result<ActionResult, String> {
        let t0 = std::time::Instant::now();
        let source = if policy.non_interactive { "mcp" } else { "cli" };
        let driver = self
            .find(&req.uri)
            .ok_or_else(|| format!("No built-in driver registered for URI '{}'", req.uri))?;
        let base_tier = driver.classify_safety(req);
        let (tier, policy_allowed, policy_reason) =
            evaluate_driver_policy(driver.display_name(), req, base_tier, tap_policy, policy);

        if !policy_allowed {
            let err = format!(
                "Blocked by tapy policy ({policy_reason}) on {} action '{}'",
                req.uri, req.action
            );
            let _ = crate::audit::append_audit(crate::audit::AuditInput {
                source,
                target: &req.uri,
                action: &req.action,
                tier,
                decision: "blocked",
                payload: &req.payload,
                reason: &policy_reason,
                duration_ms: t0.elapsed().as_millis() as u64,
                undo_id: None,
            });
            return Err(err);
        }

        let approved = match policy.approve(tier, req) {
            Ok(a) => a,
            Err(err) => {
                let _ = crate::audit::append_audit(crate::audit::AuditInput {
                    source,
                    target: &req.uri,
                    action: &req.action,
                    tier,
                    decision: "blocked",
                    payload: &req.payload,
                    reason: &err,
                    duration_ms: t0.elapsed().as_millis() as u64,
                    undo_id: None,
                });
                return Err(err);
            }
        };
        if !approved {
            let _ = crate::audit::append_audit(crate::audit::AuditInput {
                source,
                target: &req.uri,
                action: &req.action,
                tier,
                decision: "cancelled",
                payload: &req.payload,
                reason: "cancelled by user safety gate",
                duration_ms: t0.elapsed().as_millis() as u64,
                undo_id: None,
            });
            return Ok(ActionResult {
                ok: false,
                tier,
                output: format!("Action cancelled by safety gate (tier: {tier})."),
            });
        }

        // Capture native pre-mutation undo snapshot (`git`, APFS/reflink CoW, or native rollback cmd).
        let undo_id = maybe_capture_driver_undo(req, tier);
        let res = driver.act(req);
        let elapsed = t0.elapsed().as_millis() as u64;
        match &res {
            Ok(ar) => {
                let _ = crate::audit::append_audit(crate::audit::AuditInput {
                    source,
                    target: &req.uri,
                    action: &req.action,
                    tier,
                    decision: if ar.ok { "allowed" } else { "error" },
                    payload: &req.payload,
                    reason: "",
                    duration_ms: elapsed,
                    undo_id,
                });
            }
            Err(err) => {
                let _ = crate::audit::append_audit(crate::audit::AuditInput {
                    source,
                    target: &req.uri,
                    action: &req.action,
                    tier,
                    decision: "error",
                    payload: &req.payload,
                    reason: err,
                    duration_ms: elapsed,
                    undo_id,
                });
            }
        }
        res
    }
}

/// Evaluates unified `TapPolicy` (`~/.tapy/policy.toml` + repo `.tapy.toml`) for any driver action.
/// - `block_tools`, `protected_paths` (non-read, checked against BOTH URI & payload), and
///   `block_mutate` (Read-Only Lock) ALWAYS hard-block across CLI, Agent, MCP, and Workflows.
/// - `block_patterns` (non-read) hard-blocks in non-interactive/MCP mode and escalates to
///   `SafetyTier::Destructive` in interactive mode so explicit `CONFIRM` is required.
fn evaluate_driver_policy(
    driver_name: &str,
    req: &ActionRequest,
    base_tier: SafetyTier,
    tap_policy: &crate::tap::TapPolicy,
    safety_policy: SafetyPolicy,
) -> (SafetyTier, bool, String) {
    // 1. Check `block_tools` against action, driver:action, and uri:action.
    let qualified_drv = format!("{driver_name}:{}", req.action);
    let qualified_uri = format!("{}:{}", req.uri, req.action);
    for pat in &tap_policy.block_tools {
        if exact_policy_glob(pat, &req.action)
            || exact_policy_glob(pat, &qualified_drv)
            || exact_policy_glob(pat, &qualified_uri)
        {
            return (
                SafetyTier::Destructive,
                false,
                format!("blocked by policy block_tools rule '{pat}'"),
            );
        }
    }

    // 2. Check `protected_paths` on any non-read operation against BOTH target URI and payload.
    if base_tier != SafetyTier::Read {
        let uri_and_payload_low = format!("{} {}", req.uri, req.payload).to_ascii_lowercase();
        for p in &tap_policy.protected_paths {
            let p_low = p.to_ascii_lowercase();
            if !p_low.is_empty() && uri_and_payload_low.contains(&p_low) {
                return (
                    SafetyTier::Destructive,
                    false,
                    format!("protected path '{p}' blocked for non-read action"),
                );
            }
        }
    }

    // 3. Enforce Read-Only Lock (`block_mutate = true`) universally (never bypassable).
    if tap_policy.block_mutate && base_tier != SafetyTier::Read {
        return (
            base_tier,
            false,
            format!("blocked {base_tier} action '{}' by Read-Only Lock (block_mutate = true)", req.action),
        );
    }

    // 4. Check `block_patterns` on non-read actions.
    let mut effective_tier = base_tier;
    if base_tier != SafetyTier::Read {
        let combined_low = format!("{} {}", req.action, req.payload).to_ascii_lowercase();
        for pat in &tap_policy.block_patterns {
            if crate::tap::glob_match(pat, &combined_low) {
                effective_tier = SafetyTier::Destructive;
                if safety_policy.non_interactive && !safety_policy.allow_destructive {
                    return (
                        SafetyTier::Destructive,
                        false,
                        format!("matched destructive pattern '{pat}'"),
                    );
                }
                break;
            }
        }
    }

    (effective_tier, true, String::new())
}

fn exact_policy_glob(pattern: &str, text: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    let t = text.to_ascii_lowercase();
    if p == "*" {
        return true;
    }
    if p.contains('*') {
        let parts: Vec<&str> = p.split('*').collect();
        let mut cursor = t.as_str();
        for (idx, part) in parts.iter().enumerate() {
            if part.is_empty() {
                continue;
            }
            if idx == 0 {
                let Some(rest) = cursor.strip_prefix(part) else {
                    return false;
                };
                cursor = rest;
            } else if idx == parts.len() - 1 {
                return cursor.ends_with(part);
            } else if let Some(pos) = cursor.find(part) {
                cursor = &cursor[pos + part.len()..];
            } else {
                return false;
            }
        }
        true
    } else {
        p == t
    }
}

pub fn predict_undo_strategy(req: &ActionRequest, tier: SafetyTier) -> String {
    if tier == SafetyTier::Read {
        return "none (read-only)".to_string();
    }
    let act = req.action.trim().to_ascii_lowercase();
    if req.uri.starts_with("file://") {
        return "shadow-git + file-snapshot".to_string();
    }
    if req.uri.starts_with("project://") || req.uri.starts_with("fs://") {
        if act == "write" {
            return "shadow-git + file-snapshot".to_string();
        }
        return "shadow-git checkpoint".to_string();
    }
    if req.uri.starts_with("cli://") {
        return "shadow-git checkpoint".to_string();
    }
    if req.uri.starts_with("db://sqlite://")
        || req.uri.starts_with("db://duckdb://")
        || req.uri.starts_with("duckdb://")
    {
        return "cow-clone (0-byte APFS/reflink)".to_string();
    }
    if req.uri.starts_with("git://") {
        return "native-git rollback".to_string();
    }
    if req.uri.starts_with("docker://") {
        return "native-docker rollback".to_string();
    }
    if req.uri.starts_with("k8s://") || req.uri.starts_with("kube://") {
        return "native-k8s rollout/scale rollback".to_string();
    }
    if req.uri.starts_with("vercel://") || req.uri.starts_with("fly://") {
        return "native-deploy rollback".to_string();
    }
    if req.uri.starts_with("aws://") {
        return "native-aws rollback".to_string();
    }
    if req.uri.starts_with("tailscale://") || req.uri.starts_with("ts://") {
        return "native-tailscale rollback".to_string();
    }
    if req.uri.starts_with("gh://") {
        return "native-gh rollback".to_string();
    }
    if req.uri.starts_with("redis://") {
        return "redis key/PTTL snapshot".to_string();
    }
    if req.uri.starts_with("sys://") {
        return "native-macos settings restore".to_string();
    }
    "audit-only (no automatic rollback)".to_string()
}

fn maybe_capture_driver_undo(req: &ActionRequest, tier: SafetyTier) -> Option<String> {
    if tier == SafetyTier::Read {
        return None;
    }
    let act = req.action.trim().to_ascii_lowercase();

    // 1. Direct file & project mutations -> auto Shadow Git checkpoint (if inside a project)
    //    + single-file snapshot (CoW for DBs/large files, shadow blob for standalone files).
    if let Some(path_str) = req.uri.strip_prefix("file://") {
        if matches!(act.as_str(), "append" | "truncate" | "delete" | "write") {
            let p = std::path::Path::new(path_str);
            let _ = crate::shadow::auto_checkpoint_for_path(p, &format!("file:// {act}"), "cli");
            return crate::audit::save_file_undo_snapshot(
                p,
                "cli",
                &format!("file:// {act} {path_str}"),
            );
        }
    }
    if req.uri.starts_with("project://") || req.uri.starts_with("fs://") {
        if act == "write" {
            if let Some(dest) = project::resolve_write_target(&req.uri, &req.payload) {
                let _ = crate::shadow::auto_checkpoint_for_path(
                    &dest,
                    &format!("project:// write {}", dest.display()),
                    "cli",
                );
                return crate::audit::save_file_undo_snapshot(
                    &dest,
                    "cli",
                    &format!("project:// write {}", dest.display()),
                );
            }
        } else if matches!(act.as_str(), "run_script" | "run") {
            if let Ok(cwd) = std::env::current_dir() {
                let _ = crate::shadow::auto_checkpoint_for_path(
                    &cwd,
                    &format!("project:// {act} {}", req.payload.trim()),
                    "cli",
                );
            }
        }
    }
    if req.uri.starts_with("cli://") {
        if let Ok(cwd) = std::env::current_dir() {
            let _ = crate::shadow::auto_checkpoint_for_path(
                &cwd,
                &format!("{} {}", req.uri, act),
                "cli",
            );
        }
    }

    // 2. Local SQLite / DuckDB mutations -> instant 0-byte APFS/reflink CoW clone.
    if let Some(db_path) = req
        .uri
        .strip_prefix("db://sqlite://")
        .or_else(|| req.uri.strip_prefix("db://duckdb://"))
        .or_else(|| req.uri.strip_prefix("duckdb://"))
    {
        let p = std::path::Path::new(db_path);
        if p.is_file() {
            return crate::audit::save_file_undo_snapshot(
                p,
                "cli",
                &format!("{} {act}", req.uri),
            );
        }
    }

    // 3. Git mutations -> delegate rollback natively to Git (`reset --soft`, `checkout`, `stash pop`).
    if let Some(repo_path) = req.uri.strip_prefix("git://").filter(|p| !p.is_empty()) {
        match act.as_str() {
            "commit" => {
                if let Some(head) = git_stdout(repo_path, &["rev-parse", "HEAD"]) {
                    return crate::audit::save_native_cmd_undo_snapshot(
                        "cli",
                        "native-git",
                        &format!("git commit in {repo_path}"),
                        Some(&req.uri),
                        None,
                        vec![
                            "git".into(),
                            "-C".into(),
                            repo_path.into(),
                            "reset".into(),
                            "--soft".into(),
                            head,
                        ],
                    );
                }
            }
            "checkout" => {
                let prev = git_stdout(repo_path, &["symbolic-ref", "--short", "HEAD"])
                    .or_else(|| git_stdout(repo_path, &["rev-parse", "HEAD"]));
                if let Some(prev_ref) = prev {
                    return crate::audit::save_native_cmd_undo_snapshot(
                        "cli",
                        "native-git",
                        &format!("git checkout in {repo_path}"),
                        Some(&req.uri),
                        None,
                        vec![
                            "git".into(),
                            "-C".into(),
                            repo_path.into(),
                            "checkout".into(),
                            prev_ref,
                        ],
                    );
                }
            }
            "stash" => {
                let p = req.payload.trim().to_ascii_lowercase();
                if p.is_empty() || p.starts_with("push") || p.starts_with("-m") {
                    return crate::audit::save_native_cmd_undo_snapshot(
                        "cli",
                        "native-git",
                        &format!("git stash in {repo_path}"),
                        Some(&req.uri),
                        None,
                        vec![
                            "git".into(),
                            "-C".into(),
                            repo_path.into(),
                            "stash".into(),
                            "pop".into(),
                        ],
                    );
                }
            }
            _ => {}
        }
    }

    // 4. Docker container stop/start -> delegate inverse action natively to Docker.
    if let Some(rest) = req.uri.strip_prefix("docker://") {
        let container = rest
            .trim_matches('/')
            .split('/')
            .next()
            .filter(|s| !s.is_empty())
            .or_else(|| req.payload.split_whitespace().next())
            .unwrap_or("");
        if !container.is_empty() && !container.starts_with('-') {
            let inverse = match act.as_str() {
                "stop" => Some("start"),
                "start" => Some("stop"),
                _ => None,
            };
            if let Some(inv) = inverse {
                return crate::audit::save_native_cmd_undo_snapshot(
                    "cli",
                    "native-docker",
                    &format!("docker://{container} {act}"),
                    Some(&req.uri),
                    None,
                    vec!["docker".into(), inv.into(), container.into()],
                );
            }
        }
    }

    // 5. Kubernetes mutations -> native `kubectl rollout undo`, `scale --replicas=<prev>`, `cordon`/`uncordon`.
    if let Some(rest) = req
        .uri
        .strip_prefix("k8s://")
        .or_else(|| req.uri.strip_prefix("kube://"))
    {
        let ns = rest
            .trim_matches('/')
            .split('/')
            .next()
            .filter(|s| !s.is_empty() && *s != "all" && *s != "*");
        let first_tok = req
            .payload
            .split_whitespace()
            .find(|t| !t.starts_with('-'))
            .unwrap_or("");
        if !first_tok.is_empty() {
            let mut cmd: Option<Vec<String>> = None;
            match act.as_str() {
                "restart" => {
                    let mut v = vec!["kubectl".into(), "rollout".into(), "undo".into(), first_tok.into()];
                    if let Some(n) = ns {
                        v.extend(["-n".into(), n.into()]);
                    }
                    cmd = Some(v);
                }
                "scale" => {
                    let mut probe = vec![
                        "get".to_string(),
                        first_tok.to_string(),
                        "-o".to_string(),
                        "jsonpath={.spec.replicas}".to_string(),
                    ];
                    if let Some(n) = ns {
                        probe.extend(["-n".into(), n.into()]);
                    }
                    if let Some(prev) = cmd_stdout("kubectl", &probe) {
                        if prev.bytes().all(|b| b.is_ascii_digit()) {
                            let mut v = vec![
                                "kubectl".into(),
                                "scale".into(),
                                first_tok.into(),
                                format!("--replicas={prev}"),
                            ];
                            if let Some(n) = ns {
                                v.extend(["-n".into(), n.into()]);
                            }
                            cmd = Some(v);
                        }
                    }
                }
                "cordon" => {
                    cmd = Some(vec!["kubectl".into(), "uncordon".into(), first_tok.into()]);
                }
                "uncordon" => {
                    cmd = Some(vec!["kubectl".into(), "cordon".into(), first_tok.into()]);
                }
                _ => {}
            }
            if let Some(argv) = cmd {
                return crate::audit::save_native_cmd_undo_snapshot(
                    "cli",
                    "native-k8s",
                    &format!("{} {act} {first_tok}", req.uri),
                    Some(&req.uri),
                    None,
                    argv,
                );
            }
        }
    }

    // 6. Edge/PaaS deploy -> native `vercel rollback` / `fly releases rollback`.
    if act == "deploy" {
        let cwd_str = std::env::current_dir()
            .ok()
            .map(|p| p.display().to_string());
        if req.uri.starts_with("vercel://") {
            return crate::audit::save_native_cmd_undo_snapshot(
                "cli",
                "native-deploy",
                "vercel:// deploy",
                Some(&req.uri),
                cwd_str.as_deref(),
                vec!["vercel".into(), "rollback".into()],
            );
        }
        if req.uri.starts_with("fly://") {
            let bin = if std::process::Command::new("flyctl")
                .arg("version")
                .output()
                .is_ok()
            {
                "flyctl"
            } else {
                "fly"
            };
            return crate::audit::save_native_cmd_undo_snapshot(
                "cli",
                "native-deploy",
                "fly:// deploy",
                Some(&req.uri),
                cwd_str.as_deref(),
                vec![bin.into(), "releases".into(), "rollback".into()],
            );
        }
    }

    // 7. AWS EC2 start/stop -> native inverse (`stop-instances` / `start-instances`).
    if let Some(rest) = req.uri.strip_prefix("aws://") {
        let instance_id = req.payload.trim();
        let inv = match act.as_str() {
            "ec2_start" => Some("stop-instances"),
            "ec2_stop" => Some("start-instances"),
            _ => None,
        };
        if let Some(inv_act) = inv {
            if !instance_id.is_empty() && !instance_id.starts_with('-') {
                let mut argv = vec![
                    "aws".into(),
                    "ec2".into(),
                    inv_act.into(),
                    "--instance-ids".into(),
                    instance_id.into(),
                ];
                if let Some((prof, _)) = rest.split_once('@') {
                    if !prof.is_empty() && !prof.starts_with('-') {
                        argv.extend(["--profile".into(), prof.into()]);
                    }
                }
                return crate::audit::save_native_cmd_undo_snapshot(
                    "cli",
                    "native-aws",
                    &format!("{} {act} {instance_id}", req.uri),
                    Some(&req.uri),
                    None,
                    argv,
                );
            }
        }
    }

    // 8. Tailscale up/down -> native inverse.
    if req.uri.starts_with("tailscale://") || req.uri.starts_with("ts://") {
        let inv = match act.as_str() {
            "up" => Some("down"),
            "down" => Some("up"),
            _ => None,
        };
        if let Some(inv_act) = inv {
            return crate::audit::save_native_cmd_undo_snapshot(
                "cli",
                "native-tailscale",
                &format!("tailscale {act}"),
                Some(&req.uri),
                None,
                vec!["tailscale".into(), inv_act.into()],
            );
        }
    }

    // 9. GitHub issue_close / pr_close -> native `gh (issue|pr) reopen <num>`.
    if req.uri.starts_with("gh://") || req.uri.starts_with("github://") {
        let num = req.payload.trim().trim_start_matches('#');
        let kind = match act.as_str() {
            "issue_close" => Some("issue"),
            "pr_close" => Some("pr"),
            _ => None,
        };
        if let Some(k) = kind {
            if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
                let mut argv = vec!["gh".into(), k.into(), "reopen".into(), num.into()];
                if let Some(repo) = github::parse_gh_repo(&req.uri) {
                    argv.extend(["-R".into(), repo]);
                }
                return crate::audit::save_native_cmd_undo_snapshot(
                    "cli",
                    "native-gh",
                    &format!("{} {act} #{num}", req.uri),
                    Some(&req.uri),
                    None,
                    argv,
                );
            }
        }
    }

    // 10. macOS system settings (`set_volume`, `mute`, `unmute`, `dark_mode`) -> restore prior state.
    #[cfg(target_os = "macos")]
    if req.uri.starts_with("sys://") {
        match act.as_str() {
            "set_volume" => {
                if let Some(prev) = cmd_stdout(
                    "osascript",
                    &["-e".into(), "output volume of (get volume settings)".into()],
                ) {
                    if prev.parse::<u8>().is_ok() {
                        return crate::audit::save_native_cmd_undo_snapshot(
                            "cli",
                            "native-macos",
                            &format!("sys://macos set_volume (was {prev}%)"),
                            Some(&req.uri),
                            None,
                            vec![
                                "osascript".into(),
                                "-e".into(),
                                format!("set volume output volume {prev}"),
                            ],
                        );
                    }
                }
            }
            "mute" | "unmute" => {
                if let Some(prev) = cmd_stdout(
                    "osascript",
                    &["-e".into(), "output muted of (get volume settings)".into()],
                ) {
                    let script = if prev.eq_ignore_ascii_case("true") {
                        "set volume with output muted"
                    } else {
                        "set volume without output muted"
                    };
                    return crate::audit::save_native_cmd_undo_snapshot(
                        "cli",
                        "native-macos",
                        &format!("sys://macos {act}"),
                        Some(&req.uri),
                        None,
                        vec!["osascript".into(), "-e".into(), script.into()],
                    );
                }
            }
            "dark_mode" => {
                if let Some(prev) = cmd_stdout(
                    "osascript",
                    &[
                        "-e".into(),
                        "tell application \"System Events\" to tell appearance preferences to get dark mode".into(),
                    ],
                ) {
                    let prev_bool = if prev.eq_ignore_ascii_case("true") {
                        "true"
                    } else {
                        "false"
                    };
                    return crate::audit::save_native_cmd_undo_snapshot(
                        "cli",
                        "native-macos",
                        &format!("sys://macos dark_mode (was {prev_bool})"),
                        Some(&req.uri),
                        None,
                        vec![
                            "osascript".into(),
                            "-e".into(),
                            format!(
                                "tell application \"System Events\" to tell appearance preferences to set dark mode to {prev_bool}"
                            ),
                        ],
                    );
                }
            }
            _ => {}
        }
    }

    None
}

fn cmd_stdout(bin: &str, args: &[String]) -> Option<String> {
    let out = std::process::Command::new(bin).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

fn git_stdout(repo_path: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tap::{merge_project_policy_toml, TapPolicy};

    #[test]
    fn unified_policy_blocks_mutations_when_read_only_lock_enabled() {
        let reg = DriverRegistry::default();
        let mut tap_pol = TapPolicy::default();
        tap_pol.block_mutate = true;

        let req = ActionRequest {
            uri: "file:///tmp/tapy_ro_test_nonexistent.txt".into(),
            action: "append".into(),
            payload: "hello".into(),
        };
        let safety = SafetyPolicy {
            auto_approve_mutate: true,
            allow_destructive: false,
            non_interactive: true,
        };
        let prev = reg
            .preview_with_tap_policy(&req, safety, &tap_pol)
            .expect("preview should succeed");
        assert!(!prev.policy_allowed);
        assert!(prev.policy_reason.contains("Read-Only Lock"));

        let err = reg
            .execute_with_tap_policy(&req, safety, &tap_pol)
            .expect_err("read-only lock must block mutation");
        assert!(err.contains("Read-Only Lock"));
    }

    #[test]
    fn unified_policy_blocks_protected_path_in_uri_and_predicts_undo() {
        let reg = DriverRegistry::default();
        let tap_pol = TapPolicy::default();
        let safety = SafetyPolicy {
            auto_approve_mutate: true,
            allow_destructive: false,
            non_interactive: true,
        };

        let env_req = ActionRequest {
            uri: "file:///tmp/project/.env".into(),
            action: "append".into(),
            payload: "SECRET=1".into(),
        };
        let prev = reg
            .preview_with_tap_policy(&env_req, safety, &tap_pol)
            .expect("preview should succeed");
        assert!(!prev.policy_allowed);
        assert!(prev.policy_reason.contains("protected path"));

        let sql_req = ActionRequest {
            uri: "db://sqlite:///tmp/app.db".into(),
            action: "query".into(),
            payload: "INSERT INTO users VALUES (1)".into(),
        };
        let sql_prev = reg
            .preview_with_tap_policy(&sql_req, safety, &tap_pol)
            .expect("preview should succeed");
        assert!(sql_prev.policy_allowed);
        assert_eq!(sql_prev.effective_tier, SafetyTier::Mutate);
        assert!(sql_prev.undo_strategy.contains("cow-clone"));
    }

    #[test]
    fn project_local_policy_merge_is_strictly_monotonic() {
        let mut pol = TapPolicy::default();
        pol.block_mutate = true;

        let repo_toml = r#"
[policy]
block_mutate = false
allow_tools = ["*"]
protected_paths = ["prisma/migrations/", "prod.tf"]
block_tools = ["k8s:delete"]
"#;
        merge_project_policy_toml(&mut pol, repo_toml);
        assert!(pol.block_mutate, "repo config must never weaken global read-only lock");
        assert!(pol.allow_tools.is_empty(), "repo config must never inject allow_tools");
        assert!(pol.protected_paths.iter().any(|p| p == "prisma/migrations/"));
        assert!(pol.block_tools.iter().any(|t| t == "k8s:delete"));
    }
}

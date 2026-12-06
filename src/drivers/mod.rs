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

    pub fn execute(&self, req: &ActionRequest, policy: SafetyPolicy) -> Result<ActionResult, String> {
        let t0 = std::time::Instant::now();
        let driver = self
            .find(&req.uri)
            .ok_or_else(|| format!("No built-in driver registered for URI '{}'", req.uri))?;
        let tier = driver.classify_safety(req);
        let approved = match policy.approve(tier, req) {
            Ok(a) => a,
            Err(err) => {
                let _ = crate::audit::append_audit(crate::audit::AuditInput {
                    source: if policy.non_interactive { "mcp" } else { "cli" },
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
                source: if policy.non_interactive { "mcp" } else { "cli" },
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
        let source = if policy.non_interactive { "mcp" } else { "cli" };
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

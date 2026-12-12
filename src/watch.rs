use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use crate::agent::run_turn;
use crate::drivers::{ActionRequest, DriverRegistry, SafetyPolicy, SafetyTier};
use crate::llm::{ChatMessage, LlmBackend};
use crate::sniffers::{sniff_all, SniffOptions};

#[derive(Debug, Clone)]
pub struct WatchOptions {
    pub target_query: String,
    pub action: Option<String>,
    pub payload: String,
    pub rule_prompt: Option<String>,
    pub interval: Duration,
    pub max_checks: Option<usize>,
    pub eval_always: bool,
    pub eval_initial: bool,
}

impl Default for WatchOptions {
    fn default() -> Self {
        Self {
            target_query: String::new(),
            action: None,
            payload: String::new(),
            rule_prompt: None,
            interval: Duration::from_secs(10),
            max_checks: None,
            eval_always: false,
            eval_initial: false,
        }
    }
}

/// Continuously observes a target (`observe()`) at a bounded interval.
/// Spends $0 LLM tokens while state is unchanged; triggers the agent ONLY when state changes
/// (or on every tick if `--always` is passed), enabling cross-target reactive workflows.
pub fn run_watch(root: &Path, policy: SafetyPolicy, opts: WatchOptions) -> Result<(), String> {
    if opts.target_query.trim().is_empty() {
        return Err("Usage: tapy watch <uri|name> [action] [payload] [--every 10s] [--on \"<rule>\"]".into());
    }

    let ctx = sniff_all(root, SniffOptions::default());
    let uri = ctx.resolve_uri(&opts.target_query);
    let registry = DriverRegistry::default();

    let driver = registry
        .find(&uri)
        .ok_or_else(|| format!("No built-in driver registered for target '{uri}'"))?;

    let (action, payload) = resolve_watch_probe(
        &uri,
        opts.action.as_deref(),
        &opts.payload,
        opts.rule_prompt.as_deref(),
    );

    let probe_req = ActionRequest {
        uri: uri.clone(),
        action: action.clone(),
        payload: payload.clone(),
    };

    // Enforce that the recurring watch probe itself is Read-tier (never auto-mutate in a loop!).
    let probe_tier = driver.classify_safety(&probe_req);
    if probe_tier != SafetyTier::Read {
        return Err(format!(
            "Watch probe '{action}' on {uri} is classified as '{probe_tier}'. Only Read-tier probes may run in a watch loop."
        ));
    }

    let backend = if opts.rule_prompt.is_some() {
        Some(LlmBackend::discover_or_authorize(
            policy.non_interactive,
            policy.auto_approve_mutate,
        )?)
    } else {
        None
    };

    println!(
        "\x1b[1;36mtapy watch\x1b[0m \x1b[1m{}\x1b[0m \x1b[2m· probe=`{} {}` · every {}s{}\x1b[0m",
        uri,
        action,
        payload,
        opts.interval.as_secs(),
        match &opts.rule_prompt {
            Some(r) => format!(" · rule=\"{r}\""),
            None => " · observe-only ($0 tokens)".to_string(),
        }
    );

    let mut last_snapshot: Option<String> = None;
    let mut check_num = 0usize;
    let started = Instant::now();

    loop {
        check_num += 1;
        let elapsed_s = started.elapsed().as_secs();

        let current_snapshot = match driver.act(&probe_req) {
            Ok(res) => format!("[ok={}]\n{}", res.ok, res.output.trim()),
            Err(err) => format!("[error]\n{err}"),
        };

        let changed = match &last_snapshot {
            None => true,
            Some(prev) => prev != &current_snapshot,
        };

        if check_num == 1 {
            println!(
                "\x1b[2m  [+{elapsed_s:>4}s #{check_num}] initial snapshot captured ({} bytes)\x1b[0m",
                current_snapshot.len()
            );
            if opts.rule_prompt.is_none() {
                println!("{current_snapshot}\n");
            } else if opts.eval_initial || opts.eval_always {
                trigger_reactive_rule(
                    backend.as_ref().unwrap(),
                    &ctx,
                    &registry,
                    policy,
                    &uri,
                    opts.rule_prompt.as_deref().unwrap(),
                    None,
                    &current_snapshot,
                );
            }
        } else if changed || opts.eval_always {
            let label = if changed { "CHANGED" } else { "TICK" };
            println!("\x1b[1;33m  [+{elapsed_s:>4}s #{check_num}] {label} on {uri}\x1b[0m");
            if let (Some(b), Some(rule)) = (backend.as_ref(), opts.rule_prompt.as_deref()) {
                trigger_reactive_rule(
                    b,
                    &ctx,
                    &registry,
                    policy,
                    &uri,
                    rule,
                    last_snapshot.as_deref(),
                    &current_snapshot,
                );
            } else {
                println!("{current_snapshot}\n");
            }
        } else {
            eprint!("\r\x1b[2K\x1b[2m  · [+{elapsed_s:>4}s #{check_num}] unchanged ($0 tokens)\x1b[0m");
        }

        last_snapshot = Some(current_snapshot);

        if let Some(limit) = opts.max_checks {
            if check_num >= limit {
                println!("\n\x1b[2mCompleted {limit} watch check(s).\x1b[0m");
                break;
            }
        }

        thread::sleep(opts.interval);
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn trigger_reactive_rule(
    backend: &LlmBackend,
    ctx: &crate::model::ContextMap,
    registry: &DriverRegistry,
    policy: SafetyPolicy,
    uri: &str,
    rule: &str,
    previous: Option<&str>,
    current: &str,
) {
    let mut prompt = format!(
        "REACTIVE WATCH EVENT on {uri}:\n\
         User rule: {rule}\n\n"
    );
    if let Some(prev) = previous {
        prompt.push_str(&format!("PREVIOUS SNAPSHOT:\n{prev}\n\n"));
    }
    prompt.push_str(&format!(
        "CURRENT SNAPSHOT:\n{current}\n\n\
         Evaluate the user rule against this snapshot. If the rule triggers an action (e.g. `sys://macos` notify, logging to SQLite, HTTP webhook), execute it now. Otherwise concisely summarize what changed."
    ));

    let mut history: Vec<ChatMessage> = Vec::new();
    match run_turn(backend, ctx, registry, policy, &mut history, &prompt, None) {
        Ok(answer) => println!("\n{answer}\n"),
        Err(err) => eprintln!("\x1b[1;31m  watch rule error:\x1b[0m {err}\n"),
    }
}

/// Picks a sensible default Read-tier probe action for any URI scheme if the user omitted one.
pub fn resolve_watch_probe(
    uri: &str,
    explicit_action: Option<&str>,
    explicit_payload: &str,
    rule_hint: Option<&str>,
) -> (String, String) {
    if let Some(act) = explicit_action {
        if !act.trim().is_empty() {
            return (act.trim().to_string(), explicit_payload.to_string());
        }
    }
    let hint_low = rule_hint.unwrap_or("").to_ascii_lowercase();

    if uri.starts_with("http://") || uri.starts_with("https://") {
        return ("GET".to_string(), String::new());
    }
    if uri.starts_with("git://") {
        return ("status".to_string(), String::new());
    }
    if uri.starts_with("serial://") {
        return ("read".to_string(), "secs=2".to_string());
    }
    if uri.starts_with("sys://") || uri.starts_with("system://") {
        if hint_low.contains("battery") {
            return ("battery".to_string(), String::new());
        }
        if hint_low.contains("volume") || hint_low.contains("audio") {
            return ("volume".to_string(), String::new());
        }
        if hint_low.contains("clipboard") {
            return ("clipboard".to_string(), String::new());
        }
        return ("info".to_string(), String::new());
    }
    if uri.starts_with("app://") {
        if uri.to_ascii_lowercase().contains("chrome")
            || uri.to_ascii_lowercase().contains("safari")
            || uri.to_ascii_lowercase().contains("brave")
            || uri.to_ascii_lowercase().contains("arc")
        {
            return ("active_tab".to_string(), String::new());
        }
        return ("windows".to_string(), String::new());
    }
    if uri.starts_with("web://") || uri.starts_with("cdp://") || uri.starts_with("browser://") {
        return ("tabs".to_string(), String::new());
    }
    if uri.starts_with("redis://") {
        return ("info".to_string(), String::new());
    }
    if uri.starts_with("mqtt://") {
        return ("sub".to_string(), explicit_payload.to_string());
    }
    if uri.starts_with("docker://") {
        let rest = uri.strip_prefix("docker://").unwrap_or("").trim_matches('/');
        if !rest.is_empty() && !rest.eq_ignore_ascii_case("local") && !rest.eq_ignore_ascii_case("ps") {
            return ("logs".to_string(), "30".to_string());
        }
        return ("ps".to_string(), String::new());
    }
    if uri.starts_with("k8s://") || uri.starts_with("kube://") {
        if hint_low.contains("event") || hint_low.contains("warn") {
            return ("events".to_string(), String::new());
        }
        return ("pods".to_string(), String::new());
    }
    if uri.starts_with("ssh://") {
        return ("status".to_string(), String::new());
    }
    if uri.starts_with("gh://") || uri.starts_with("github://") {
        if hint_low.contains("pr") {
            return ("prs".to_string(), String::new());
        }
        return ("runs".to_string(), String::new());
    }
    if uri.starts_with("file://") {
        if hint_low.contains("error") || hint_low.contains("trace") || hint_low.contains("500") {
            return ("errors".to_string(), String::new());
        }
        return ("tail".to_string(), "30".to_string());
    }
    if uri.starts_with("apple://calendar") {
        return ("today".to_string(), String::new());
    }
    if uri.starts_with("apple://mail") {
        return ("unread".to_string(), String::new());
    }
    if uri.starts_with("apple://") {
        return ("list".to_string(), String::new());
    }
    if uri.starts_with("aws://") {
        let low = uri.to_ascii_lowercase();
        if low.contains("/logs") || low.starts_with("aws://logs") || low.contains("@logs") {
            return ("logs".to_string(), "5m".to_string());
        }
        if low.contains("ec2") {
            return ("ec2".to_string(), String::new());
        }
        if low.contains("s3") {
            return ("s3".to_string(), String::new());
        }
        if low.contains("cost") {
            return ("cost".to_string(), String::new());
        }
        if low.contains("rds") {
            return ("rds".to_string(), String::new());
        }
        if low.contains("lambda") {
            return ("lambda".to_string(), String::new());
        }
        return ("alarms".to_string(), String::new());
    }
    if uri.starts_with("proc://") {
        if uri.contains("port:") || uri.contains("port/") {
            return ("port".to_string(), String::new());
        }
        if hint_low.contains("mem") || hint_low.contains("ram") {
            return ("mem".to_string(), "15".to_string());
        }
        return ("top".to_string(), "15".to_string());
    }
    if uri.starts_with("net://") {
        let rest = uri.strip_prefix("net://").unwrap_or("").trim_matches('/');
        if rest.is_empty() || rest.eq_ignore_ascii_case("lan") {
            return ("lan".to_string(), String::new());
        }
        if hint_low.contains("cert") || hint_low.contains("tls") || hint_low.contains("ssl") {
            return ("cert".to_string(), String::new());
        }
        if hint_low.contains("dns") {
            return ("dns".to_string(), String::new());
        }
        return ("tcp".to_string(), String::new());
    }
    if uri.starts_with("workspace://") {
        return ("dirty".to_string(), String::new());
    }
    if uri.starts_with("db://") || uri.starts_with("postgres://") {
        return ("query".to_string(), explicit_payload.to_string());
    }
    ("list".to_string(), explicit_payload.to_string())
}

/// Parses human durations like `5s`, `2m`, `10` (seconds) into `Duration` (clamped 1s..3600s).
pub fn parse_interval(spec: &str) -> Result<Duration, String> {
    let t = spec.trim().to_ascii_lowercase();
    if let Some(m) = t.strip_suffix('m') {
        let mins: u64 = m
            .trim()
            .parse()
            .map_err(|_| format!("Invalid duration '{spec}'"))?;
        return Ok(Duration::from_secs((mins * 60).clamp(1, 3600)));
    }
    let s = t.strip_suffix('s').unwrap_or(&t);
    let secs: u64 = s
        .trim()
        .parse()
        .map_err(|_| format!("Invalid duration '{spec}' (use e.g. 5s, 30s, 2m)"))?;
    Ok(Duration::from_secs(secs.clamp(1, 3600)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_watch_intervals_and_default_probes() {
        assert_eq!(parse_interval("10s").unwrap(), Duration::from_secs(10));
        assert_eq!(parse_interval("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_interval("5").unwrap(), Duration::from_secs(5));

        assert_eq!(
            resolve_watch_probe("sys://macos", None, "", Some("alert if battery < 15%")),
            ("battery".into(), "".into())
        );
        assert_eq!(
            resolve_watch_probe("http://127.0.0.1:8000/health", None, "", None),
            ("GET".into(), "".into())
        );
        assert_eq!(
            resolve_watch_probe("serial:///dev/cu.usbmodem1", None, "", None),
            ("read".into(), "secs=2".into())
        );
    }
}

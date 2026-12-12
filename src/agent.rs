use std::collections::HashSet;
use std::io::{self, Write};
use std::path::Path;

use crate::drivers::{ActionRequest, DriverRegistry, SafetyPolicy, SafetyTier};
use crate::json::{extract_json_object, JsonValue};
use crate::llm::{
    classify_prompt_intent, complete_with_fallback_session, ChatMessage, LlmBackend, LlmSession,
    TaskIntent,
};
use crate::memory::{
    append_history, append_session_summary, format_memory_for_prompt,
    format_relevant_memory_for_prompt, remember_global, remember_note,
};
use crate::model::ContextMap;
use crate::sniffers::{sniff_all, SniffOptions};
use crate::spinner::Spinner;

const MAX_TOOL_STEPS: usize = 8;

/// Runs a single natural-language turn with lazy target binding, project memory, optional specialist persona/skill, and 3-tier safety gating.
/// Reuses a single warm `LlmSession` across all ReAct steps in the turn.
pub fn run_turn(
    backend: &LlmBackend,
    ctx: &ContextMap,
    registry: &DriverRegistry,
    policy: SafetyPolicy,
    history: &mut Vec<ChatMessage>,
    user_input: &str,
    extra_persona: Option<&str>,
) -> Result<String, String> {
    let mut session = LlmSession::new();
    run_turn_with_session(
        backend,
        ctx,
        registry,
        policy,
        history,
        user_input,
        extra_persona,
        &mut session,
    )
}

/// Runs a turn using a caller-owned `LlmSession` so multi-turn sessions (`tapy chat`)
/// keep the same warm CLI process / remote conversation ID across user turns.
pub fn run_turn_with_session(
    backend: &LlmBackend,
    ctx: &ContextMap,
    registry: &DriverRegistry,
    policy: SafetyPolicy,
    history: &mut Vec<ChatMessage>,
    user_input: &str,
    extra_persona: Option<&str>,
    session: &mut LlmSession,
) -> Result<String, String> {
    let root_path = Path::new(&ctx.root);
    let fresh_sys = build_system_prompt(ctx, root_path, user_input, extra_persona);
    if history.is_empty() {
        history.push(ChatMessage::system(fresh_sys));
    } else if history[0].role == "system" {
        // Always refresh system context + relevant distilled memory when app/folder/query changes!
        history[0].content = fresh_sys;
    }
    history.push(ChatMessage::user(user_input));

    let initial_intent = classify_prompt_intent(user_input, extra_persona.is_some());
    let quick_chain: Vec<LlmBackend> = LlmBackend::discover_chain_for_task(TaskIntent::Quick)
        .unwrap_or_else(|_| vec![backend.clone()])
        .into_iter()
        // Never use small on-device Apple Intelligence 3B inside the multi-tool JSON agent loop
        // (it hallucinates fake JSON or roleplays "Sure thing!" instead of calling real drivers).
        .filter(|b| !matches!(b.provider, crate::llm::ProviderKind::AppleIntelligence))
        .collect();
    let coding_chain = LlmBackend::discover_chain_for_task(TaskIntent::Coding)
        .unwrap_or_else(|_| vec![backend.clone()]);

    let mut seen_calls: HashSet<String> = HashSet::new();
    let mut observations: Vec<String> = Vec::new();
    let mut duplicate_streak = 0usize;

    for step in 0..MAX_TOOL_STEPS {
        // Multi-chain routing: step 0 uses quick tool-capable brain when available,
        // auto-promoting to full Coding chain for tool synthesis (step >= 1) or when quick_chain is empty.
        let active_chain =
            if step == 0 && initial_intent == TaskIntent::Quick && !quick_chain.is_empty() {
                &quick_chain
            } else {
                &coding_chain
            };
        let lead = &active_chain[0];
        let spin_label = if step == 0 {
            format!("thinking with {}…", lead.label)
        } else {
            format!("reasoning with {} (step {})…", lead.label, step + 1)
        };
        let spinner = Spinner::start(spin_label);
        let raw_reply = complete_with_fallback_session(active_chain, history, session);
        spinner.stop();
        let (raw_reply, _used_brain) = raw_reply?;
        history.push(ChatMessage::assistant(raw_reply.clone()));

        let Some(cmd) = extract_json_object(&raw_reply) else {
            let answer = raw_reply.trim().to_string();
            let _ = append_history(root_path, user_input, &answer);
            return Ok(answer);
        };

        let Some(tool) = cmd.get_str("tool") else {
            // Small local models (e.g. Apple Intelligence 3B) sometimes hallucinate fake JSON like
            // `{"action": "open_chrome", "result": true}` instead of calling a real tapy tool.
            // Never return fake JSON as a final answer — escalate cleanly to the strong coding brain!
            if step + 1 < MAX_TOOL_STEPS {
                history.pop();
                history.push(ChatMessage::user(
                    "Invalid response format: you did NOT execute any real tool. You MUST call a real tool using {\"tool\":\"act\",\"uri\":\"...\",\"action\":\"...\",\"payload\":\"...\"} (or {\"tool\":\"introspect\",...}) first, or return {\"tool\":\"final\",\"answer\":\"...\"} in plain English.",
                ));
                continue;
            }
            let answer = raw_reply.trim().to_string();
            let _ = append_history(root_path, user_input, &answer);
            return Ok(answer);
        };
        let nudge = if step + 2 >= MAX_TOOL_STEPS {
            "\n[IMPORTANT] Final tool step reached. On your next response you MUST return {\"tool\": \"final\", \"answer\": \"...\"} summarizing your findings."
        } else {
            ""
        };

        match tool {
            "final" => {
                apply_optional_learning(&cmd, root_path);
                let answer = cmd
                    .get_str("answer")
                    .map(String::from)
                    .unwrap_or_else(|| raw_reply.trim().to_string());
                let _ = append_history(root_path, user_input, &answer);
                return Ok(answer);
            }
            "remember" => {
                duplicate_streak = 0;
                let note = cmd.get_str("note").unwrap_or("").trim();
                let is_global = cmd
                    .get_str("scope")
                    .map(|s| s.eq_ignore_ascii_case("global") || s.eq_ignore_ascii_case("user"))
                    .unwrap_or(false);
                eprintln!(
                    "\x1b[2m  ↳ [mem]  remember{} \"{note}\"\x1b[0m",
                    if is_global { " (global)" } else { "" }
                );
                let res = if is_global {
                    remember_global(note)
                } else {
                    remember_note(root_path, note)
                };
                let obs = match res {
                    Ok(path) => format!("Saved memory note to {}", path.display()),
                    Err(e) => format!("MEMORY ERROR: {e}"),
                };
                observations.push(obs.clone());
                history.push(ChatMessage::user(format!("TOOL RESULT:\n{obs}{nudge}")));
            }
            "introspect" => {
                let raw_uri = cmd.get_str("uri").unwrap_or("");
                let uri = ctx.resolve_uri(raw_uri);
                let call_sig = format!("introspect|{uri}");
                if !seen_calls.insert(call_sig) {
                    duplicate_streak += 1;
                    if duplicate_streak >= 2 {
                        break;
                    }
                    history.push(ChatMessage::user(
                        "You ALREADY introspected that exact target above. Do NOT call introspect again. Return {\"tool\": \"final\", \"answer\": \"<clear concise summary>\"} now.",
                    ));
                    continue;
                }
                duplicate_streak = 0;
                eprintln!("\x1b[2m  ↳ [bind] introspect {uri}\x1b[0m");
                let obs = match registry.introspect(&uri) {
                    Ok(info) => info.format_for_llm(),
                    Err(e) => format!("INTROSPECT ERROR for {uri}: {e}"),
                };
                observations.push(obs.clone());
                history.push(ChatMessage::user(format!("TOOL RESULT:\n{obs}{nudge}")));
            }
            "act" => {
                let raw_uri = cmd.get_str("uri").unwrap_or("");
                let uri = ctx.resolve_uri(raw_uri);
                let action = cmd.get_str("action").unwrap_or("").to_string();
                let payload = cmd.get_str("payload").unwrap_or("").to_string();
                let call_sig = format!("act|{uri}|{action}|{payload}");
                if !seen_calls.insert(call_sig) {
                    duplicate_streak += 1;
                    if duplicate_streak >= 2 {
                        break;
                    }
                    history.push(ChatMessage::user(
                        "You ALREADY ran that exact action above. Do NOT repeat it. Return {\"tool\": \"final\", \"answer\": \"<clear concise summary>\"} now.",
                    ));
                    continue;
                }
                duplicate_streak = 0;
                let req = ActionRequest {
                    uri: uri.clone(),
                    action: action.clone(),
                    payload,
                };
                eprintln!("\x1b[2m  ↳ [act]  {uri} -> {action}\x1b[0m");
                let (act_ok, obs) = match registry.execute_in(&req, policy, Some(root_path)) {
                    Ok(res) => (
                        res.ok,
                        format!(
                            "ACTION RESULT (ok={}, tier={}):\n{}",
                            res.ok, res.tier, res.output
                        ),
                    ),
                    Err(e) => (false, format!("ACTION ERROR: {e}")),
                };
                if act_ok {
                    if let Some(ans) = extract_then_final(&cmd) {
                        apply_optional_learning(&cmd, root_path);
                        let _ = append_history(root_path, user_input, &ans);
                        return Ok(ans);
                    }
                }
                observations.push(obs.clone());
                history.push(ChatMessage::user(format!("TOOL RESULT:\n{obs}{nudge}")));
            }
            "batch" => {
                let calls = cmd
                    .get("calls")
                    .and_then(|v| v.as_array())
                    .map(|s| s.to_vec())
                    .unwrap_or_default();
                if calls.is_empty() {
                    duplicate_streak += 1;
                    if duplicate_streak >= 2 {
                        break;
                    }
                    history.push(ChatMessage::user(
                        "Empty 'batch' calls array. Pass {\"tool\":\"batch\",\"calls\":[...]} or return {\"tool\":\"final\",\"answer\":\"...\"}.",
                    ));
                    continue;
                }
                duplicate_streak = 0;
                let obs = execute_batch_calls(
                    ctx,
                    root_path,
                    registry,
                    policy,
                    &calls,
                    &mut seen_calls,
                );
                if batch_output_succeeded(&obs) {
                    if let Some(ans) = extract_then_final(&cmd) {
                        apply_optional_learning(&cmd, root_path);
                        let _ = append_history(root_path, user_input, &ans);
                        return Ok(ans);
                    }
                }
                observations.push(obs.clone());
                history.push(ChatMessage::user(format!("TOOL RESULT:\n{obs}{nudge}")));
            }
            "create_workflow" => {
                duplicate_streak = 0;
                let wf_name = cmd.get_str("name").unwrap_or("workflow").trim();
                let wf_toml = cmd.get_str("toml").unwrap_or("").trim();
                let is_global = matches!(cmd.get("global"), Some(JsonValue::Bool(true)));
                let obs = if wf_toml.is_empty() {
                    "WORKFLOW ERROR: missing required 'toml' string.".to_string()
                } else {
                    match crate::workflow::parse_workflow_toml(wf_toml, None) {
                        Err(e) => format!("WORKFLOW VALIDATION ERROR: {e}. Fix the TOML and retry."),
                        Ok(spec) => {
                            let req = ActionRequest {
                                uri: format!("workflow://{wf_name}"),
                                action: "create_workflow".into(),
                                payload: format!(
                                    "{} step(s){}",
                                    spec.steps.len(),
                                    if is_global { " (global)" } else { " (project)" }
                                ),
                            };
                            eprintln!("\x1b[2m  ↳ [wf]   create_workflow '{wf_name}' ({} step(s))\x1b[0m", spec.steps.len());
                            match policy.approve(SafetyTier::Mutate, &req) {
                                Ok(true) => match crate::workflow::save_workflow_toml_in(
                                    &crate::memory::tapy_home(),
                                    root_path,
                                    wf_name,
                                    wf_toml,
                                    is_global,
                                ) {
                                    Ok((path, _)) => {
                                        let slug = crate::workflow::sanitize_workflow_slug(wf_name)
                                            .unwrap_or_else(|_| wf_name.to_string());
                                        format!(
                                            "Saved validated workflow to {}.\nRun with: tapy run {slug} --dry-run  or  tapy run {slug}",
                                            path.display()
                                        )
                                    }
                                    Err(e) => format!("WORKFLOW SAVE ERROR: {e}"),
                                },
                                Ok(false) => "Workflow creation cancelled by user safety gate.".into(),
                                Err(e) => format!("WORKFLOW BLOCKED: {e}"),
                            }
                        }
                    }
                };
                observations.push(obs.clone());
                history.push(ChatMessage::user(format!("TOOL RESULT:\n{obs}{nudge}")));
            }
            other => {
                duplicate_streak += 1;
                if duplicate_streak >= 2 {
                    break;
                }
                history.push(ChatMessage::user(format!(
                    "Unknown tool '{other}'. Respond using JSON with tool = 'introspect', 'act', 'batch', 'create_workflow', 'remember', or 'final'."
                )));
            }
        }
    }

    // Graceful final synthesis: never discard collected observations if the model kept trying to call tools.
    if !observations.is_empty() {
        history.push(ChatMessage::user(
            "Stop calling tools now. Using ONLY the TOOL RESULTs already collected above, return {\"tool\": \"final\", \"answer\": \"<concise helpful summary>\"}.",
        ));
        let spinner = Spinner::start("synthesizing final answer…");
        let synth = complete_with_fallback_session(&coding_chain, history, session);
        spinner.stop();
        if let Ok((raw, _)) = synth {
            let answer = extract_json_object(&raw)
                .and_then(|j| j.get_str("answer").map(String::from))
                .unwrap_or_else(|| raw.trim().to_string());
            if !answer.is_empty() {
                let _ = append_history(root_path, user_input, &answer);
                return Ok(answer);
            }
        }
        let fallback = observations.last().cloned().unwrap_or_default();
        let _ = append_history(root_path, user_input, &fallback);
        return Ok(fallback);
    }

    Err("Reached maximum tool steps without a final answer.".to_string())
}

/// Interactive multi-turn sidecar REPL in the current directory/context.
pub fn run_chat_repl(
    root: &Path,
    policy: SafetyPolicy,
    extra_persona: Option<&str>,
) -> Result<(), String> {
    let backend =
        LlmBackend::discover_or_authorize(policy.non_interactive, policy.auto_approve_mutate)?;

    let mut ctx = sniff_all(root, SniffOptions::default());
    let registry = DriverRegistry::default();
    let mut history: Vec<ChatMessage> = Vec::new();
    let mut session = LlmSession::new();

    println!(
        "\x1b[1;36mtapy chat\x1b[0m \x1b[2m· {} ({}) · {} target(s) sniffed in {:.1}ms\x1b[0m",
        backend.label,
        backend.model,
        ctx.targets.len(),
        ctx.total_elapsed.as_secs_f64() * 1000.0
    );
    println!(
        "\x1b[2mCommands: /targets · /memory · /resniff · /checkpoint [msg] · /diff · /undo · /audit · /run [wf] · /quit\x1b[0m\n"
    );

    let stdin = io::stdin();
    loop {
        print!("\x1b[1;36mtapy>\x1b[0m ");
        let _ = io::stdout().flush();

        let mut line = String::new();
        let n = stdin
            .read_line(&mut line)
            .map_err(|e| format!("failed reading input: {e}"))?;
        if n == 0 {
            break;
        }
        let input = line.trim();
        if input.is_empty() {
            continue;
        }
        if handle_chat_slash_command(input, root, &mut ctx, &mut history, policy) {
            if input == "/resniff" {
                session.reset();
            }
            if matches!(input, "/quit" | "/exit" | "exit" | "quit") {
                break;
            }
            continue;
        }

        match run_turn_with_session(
            &backend,
            &ctx,
            &registry,
            policy,
            &mut history,
            input,
            extra_persona,
            &mut session,
        ) {
            Ok(answer) => println!("\n{answer}\n"),
            Err(err) => eprintln!("\x1b[1;31merror:\x1b[0m {err}\n"),
        }
    }

    Ok(())
}

fn build_relevant_driver_hints(ctx: &ContextMap, query: &str) -> String {
    let q = query.to_ascii_lowercase();
    let has_uri = |prefix: &str| ctx.targets.iter().any(|t| t.uri.starts_with(prefix));
    let mut hints: Vec<&str> = Vec::new();

    if has_uri("workspace://")
        || q.contains("workspace")
        || q.contains("bloat")
        || q.contains("dirty")
        || q.contains("radar")
    {
        hints.push("* workspace:///... -> find|dirty|bloat|radar");
    }
    if has_uri("git://")
        || q.contains("git")
        || q.contains("diff")
        || q.contains("branch")
        || q.contains("commit")
    {
        hints.push("* git:///... -> status|diff|log|branches");
    }
    if has_uri("project://")
        || q.contains("file")
        || q.contains("script")
        || q.contains("project")
        || q.contains("run")
    {
        hints.push("* project://... -> list|read|scripts|run_script|write");
    }
    if has_uri("http://")
        || has_uri("https://")
        || q.contains("http")
        || q.contains("api")
        || q.contains("server")
        || q.contains("port")
    {
        hints.push("* http://... -> GET /path | POST /path");
    }
    if has_uri("db://sqlite://") || q.contains("sqlite") || q.contains("table") || q.contains("sql")
    {
        hints.push("* db://sqlite:///... -> query \"SELECT ...\"");
    }
    if q.contains("postgres") || q.contains("psql") || q.contains("pg") {
        hints.push("* postgres://... -> tables|schema|query");
    }
    if q.contains("redis") || q.contains("cache") || q.contains("queue") {
        hints.push("* redis://host:6379 -> info|keys|get|set|del");
    }
    if q.contains("mqtt") || q.contains("iot") || q.contains("sensor") {
        hints.push("* mqtt://host:1883 -> sub \"topic 3\" | pub \"topic msg\"");
    }
    if q.contains("docker") || q.contains("container") {
        hints.push("* docker://[name] -> ps|logs|stats|env|restart|exec");
    }
    if q.contains("k8s") || q.contains("kube") || q.contains("pod") {
        hints.push("* k8s://[ns[/pod]] -> pods|events|logs|describe|restart");
    }
    if q.contains("aws")
        || q.contains("ec2")
        || q.contains("s3")
        || q.contains("lambda")
        || q.contains("cost")
        || q.contains("cloud")
    {
        hints.push("* aws://[prof@]svc -> whoami|ec2|s3|lambda|logs|ecs|rds|alarms|cost|raw");
    }
    if q.contains("ssh") || q.contains("remote") || q.contains("vps") {
        hints.push("* ssh://[user@]host -> status|disk|logs|tail|services|run");
    }
    if q.contains("gh")
        || q.contains("github")
        || q.contains("pr")
        || q.contains("issue")
        || q.contains("ci")
    {
        hints.push("* gh://[owner/repo] -> prs|pr_diff|runs|run_logs|issues");
    }
    if q.contains("proc")
        || q.contains("cpu")
        || q.contains("ram")
        || q.contains("memory")
        || q.contains("port")
        || q.contains("kill")
    {
        hints.push("* proc://[top|port:N] -> top|mem|find|port|ports|term|kill");
    }
    if q.contains("net")
        || q.contains("dns")
        || q.contains("cert")
        || q.contains("tls")
        || q.contains("ping")
        || q.contains("ip")
        || q.contains("lan")
    {
        hints.push("* net://[host[:port]] -> dns|tcp|cert|ping|headers|lan|ip");
    }
    if q.contains("log") || q.contains("csv") || q.contains("pdf") || q.contains("file://") {
        hints.push("* file:///path -> tail|head|grep|errors|csv|stats|read");
    }
    if q.contains("calendar")
        || q.contains("reminder")
        || q.contains("note")
        || q.contains("finder")
        || q.contains("mail")
        || q.contains("apple://")
    {
        hints.push("* apple://calendar|reminders|notes|finder|mail -> today|upcoming|list|search|read|add|create|selection|unread");
    }
    if has_uri("app://")
        || q.contains("chrome")
        || q.contains("safari")
        || q.contains("tab")
        || q.contains("page")
        || q.contains("window")
        || q.contains("video")
        || q.contains("youtube")
    {
        hints.push("* app://<bundle> -> tabs|active_tab|read_page|click_page|fill_page|eval_js|ui_tree|menus|click|shortcut");
    }
    if has_uri("web://")
        || has_uri("browser://")
        || has_uri("cdp://")
        || q.contains("web://")
        || q.contains("cdp")
        || q.contains("dom")
        || q.contains("console")
        || q.contains("network")
        || q.contains("devtools")
        || q.contains("screenshot")
        || q.contains("headless")
    {
        hints.push("* web:// (isolated DevTools browser; aliases browser://, cdp://) -> tabs|read_dom|console|network|wait_for|launch|screenshot|press|click|fill|navigate|eval");
    }
    if has_uri("serial://")
        || has_uri("hardware://")
        || q.contains("arduino")
        || q.contains("serial")
    {
        hints.push(
            "* serial:///dev/... -> read|send | hardware://sketch/... -> read|compile|upload",
        );
    }
    if has_uri("mcp://") || q.contains("mcp") {
        hints.push("* mcp://<server> -> <tool_name> with JSON payload");
    }
    if q.contains("battery")
        || q.contains("volume")
        || q.contains("mouse")
        || q.contains("clipboard")
        || q.contains("bluetooth")
        || q.contains("notify")
        || q.contains("macos")
        || q.contains("system")
        || q.contains("screen")
    {
        hints.push("* sys://macos -> info|battery|volume|set_volume|mute|clipboard|accessories|mouse_pos|mouse_click|notify|dark_mode|screenshot");
    }

    if hints.is_empty() {
        hints.push("* app://<bundle> | sys://macos | git:///... | project://... | http://... | cli://<bin>");
    }
    hints.join("\n")
}

fn build_system_prompt(
    ctx: &ContextMap,
    root: &Path,
    query: &str,
    extra_persona: Option<&str>,
) -> String {
    // Strictly token-budgeted distilled memory (~150 tokens max, NEVER raw chat history).
    let mem = format_relevant_memory_for_prompt(root, query, 600);
    let mem_section = if mem.is_empty() {
        String::new()
    } else {
        format!("\n{mem}")
    };
    let persona_section = match extra_persona {
        Some(p) if !p.trim().is_empty() => format!("\n{p}\n"),
        _ => String::new(),
    };

    let custom_drivers = crate::drivers::custom::load_custom_drivers();
    let custom_section = if custom_drivers.is_empty() {
        String::new()
    } else {
        let mut s = String::from("\nCUSTOM DRIVERS:\n");
        for d in &custom_drivers {
            let acts: Vec<&str> = d.actions.keys().map(String::as_str).collect();
            s.push_str(&format!(
                "* {} ({}) [{}]\n",
                d.driver_name,
                d.scheme,
                acts.join("|")
            ));
        }
        s
    };

    let relevant_hints = build_relevant_driver_hints(ctx, query);
    let browser_tip = if query.to_ascii_lowercase().contains("play")
        || query.to_ascii_lowercase().contains("video")
        || query.to_ascii_lowercase().contains("youtube")
    {
        "\n- Media tip: Chrome often blocks JS video.play(); use OS shortcut `k` or `space` via app:// and verify."
    } else {
        ""
    };

    format!(
        "You are tapy, a fast universal sidecar agent.\n\
         {context}{mem_section}{persona_section}{custom_section}\n\
         RELEVANT DRIVERS:\n\
         {relevant_hints}\n\
         ALL 27 BUILT-IN SCHEMES: workspace://, git://, gh://, project://, db://sqlite://, duckdb://, postgres://, mysql://, redis://, mqtt://, docker://, k8s://, aws://, vercel://, fly://, cf://, tailscale://, ssh://, proc://, net://, file://, apple://, http://, app://, web://, sys://macos, serial://, mcp://, cli://\n\
         RULES (respond with ONE JSON object only):\n\
         - Skip introspect when actions are already listed under RELEVANT DRIVERS; only call {{\"tool\":\"introspect\",\"uri\":\"<URI>\"}} for unknown schemas.\n\
         - Act: {{\"tool\":\"act\",\"uri\":\"<URI>\",\"action\":\"<act>\",\"payload\":\"<arg>\"}} (if this is the final step and you don't need to inspect its output, add \"then_final\":\"<concise summary>\" to finish immediately in 1 turn!)\n\
         - Parallel multi-target reads (runs concurrently in 1 turn!): {{\"tool\":\"batch\",\"calls\":[{{\"tool\":\"act\",\"uri\":\"...\",\"action\":\"...\",\"payload\":\"...\"}},...]}} (also supports optional \"then_final\" when terminal).\n\
         - Create reusable workflow (.tapy/workflows/<name>.toml): {{\"tool\":\"create_workflow\",\"name\":\"<slug>\",\"toml\":\"<valid workflow TOML>\",\"global\":false}}\n\
         - Save explicit memory: {{\"tool\":\"remember\",\"scope\":\"project|global\",\"note\":\"<concise fact>\"}}\n\
         - Final answer: {{\"tool\":\"final\",\"answer\":\"<concise answer>\"}} (optionally add short \"learn_user\", \"learn_project\", or <=12-word \"summary\" ONLY when a genuinely reusable fact/preference appeared).\n\
         - Minimize round-trips (prefer direct `act` / `batch` + `then_final` when terminal); never fabricate real state or repeat the same call.{browser_tip}",
        context = ctx.to_prompt_context(),
    )
}

fn apply_optional_learning(cmd: &JsonValue, root_path: &Path) {
    if let Some(u) = cmd
        .get_str("learn_user")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = remember_global(u);
    }
    if let Some(p) = cmd
        .get_str("learn_project")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = remember_note(root_path, p);
    }
    if let Some(sum) = cmd
        .get_str("summary")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = append_session_summary(root_path, sum);
    }
}

fn extract_then_final(cmd: &JsonValue) -> Option<String> {
    cmd.get_str("then_final")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn batch_output_succeeded(obs: &str) -> bool {
    !obs.contains("ACTION ERROR:")
        && !obs.contains("INTROSPECT ERROR")
        && !obs.contains("ACTION RESULT (ok=false")
}

#[derive(Debug, Clone)]
enum BatchSpec {
    Introspect {
        idx: usize,
        uri: String,
    },
    ReadAct {
        idx: usize,
        req: ActionRequest,
    },
    GatedAct {
        idx: usize,
        req: ActionRequest,
    },
    Skipped {
        idx: usize,
        note: String,
    },
}

/// Executes a batch of tool calls from the ReAct loop:
/// - All `introspect` and `SafetyTier::Read` actions execute concurrently via `std::thread::scope`.
/// - Any `Mutate`/`Destructive` actions execute safely sequentially through the safety gate.
/// - Outputs are reassembled in exact original call order.
pub fn execute_batch_calls(
    ctx: &ContextMap,
    root_path: &Path,
    registry: &DriverRegistry,
    policy: SafetyPolicy,
    calls: &[JsonValue],
    seen_calls: &mut HashSet<String>,
) -> String {
    const MAX_BATCH: usize = 6;
    let slice = &calls[..calls.len().min(MAX_BATCH)];
    let mut read_specs: Vec<BatchSpec> = Vec::new();
    let mut gated_specs: Vec<BatchSpec> = Vec::new();
    let mut skipped_specs: Vec<BatchSpec> = Vec::new();

    for (idx, call) in slice.iter().enumerate() {
        let kind = call.get_str("tool").unwrap_or("act");
        let raw_uri = call.get_str("uri").unwrap_or("");
        let uri = ctx.resolve_uri(raw_uri);
        match kind {
            "introspect" => {
                let sig = format!("introspect|{uri}");
                if !seen_calls.insert(sig) {
                    skipped_specs.push(BatchSpec::Skipped {
                        idx,
                        note: format!("SKIPPED duplicate introspect {uri}"),
                    });
                } else {
                    read_specs.push(BatchSpec::Introspect { idx, uri });
                }
            }
            "act" => {
                let action = call.get_str("action").unwrap_or("").to_string();
                let payload = call.get_str("payload").unwrap_or("").to_string();
                let sig = format!("act|{uri}|{action}|{payload}");
                if !seen_calls.insert(sig) {
                    skipped_specs.push(BatchSpec::Skipped {
                        idx,
                        note: format!("SKIPPED duplicate act {uri} -> {action}"),
                    });
                    continue;
                }
                let req = ActionRequest {
                    uri: uri.clone(),
                    action,
                    payload,
                };
                let is_read = registry
                    .find(&uri)
                    .map(|d| d.classify_safety(&req) == SafetyTier::Read)
                    .unwrap_or(false);
                if is_read {
                    read_specs.push(BatchSpec::ReadAct { idx, req });
                } else {
                    gated_specs.push(BatchSpec::GatedAct { idx, req });
                }
            }
            other => {
                skipped_specs.push(BatchSpec::Skipped {
                    idx,
                    note: format!("Unsupported batch tool '{other}' (use 'introspect' or 'act')"),
                });
            }
        }
    }

    if !read_specs.is_empty() {
        eprintln!(
            "\x1b[2m  ↳ [batch] running {} read-only call(s) in parallel…\x1b[0m",
            read_specs.len()
        );
    }

    let mut ordered: Vec<(usize, String)> = Vec::with_capacity(slice.len());
    for sk in skipped_specs {
        if let BatchSpec::Skipped { idx, note } = sk {
            ordered.push((idx, note));
        }
    }

    // Run all read-only calls concurrently with scoped threads (zero extra dependencies).
    let read_results: Vec<(usize, String)> = std::thread::scope(|s| {
        let handles: Vec<_> = read_specs
            .into_iter()
            .map(|spec| {
                s.spawn(move || match spec {
                    BatchSpec::Introspect { idx, uri } => {
                        let body = match registry.introspect(&uri) {
                            Ok(info) => info.format_for_llm(),
                            Err(e) => format!("INTROSPECT ERROR for {uri}: {e}"),
                        };
                        (idx, format!("[introspect {uri}]\n{body}"))
                    }
                    BatchSpec::ReadAct { idx, req } => {
                        let body = match registry.execute_in(&req, policy, Some(root_path)) {
                            Ok(res) => format!(
                                "ACTION RESULT (ok={}, tier={}):\n{}",
                                res.ok, res.tier, res.output
                            ),
                            Err(e) => format!("ACTION ERROR: {e}"),
                        };
                        (idx, format!("[act {} -> {}]\n{body}", req.uri, req.action))
                    }
                    _ => (0, String::new()),
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect()
    });
    ordered.extend(read_results);

    // Run any state-changing calls sequentially so interactive confirmations never race.
    for spec in gated_specs {
        if let BatchSpec::GatedAct { idx, req } = spec {
            eprintln!("\x1b[2m  ↳ [act]  {} -> {}\x1b[0m", req.uri, req.action);
            let body = match registry.execute_in(&req, policy, Some(root_path)) {
                Ok(res) => format!(
                    "ACTION RESULT (ok={}, tier={}):\n{}",
                    res.ok, res.tier, res.output
                ),
                Err(e) => format!("ACTION ERROR: {e}"),
            };
            ordered.push((idx, format!("[act {} -> {}]\n{body}", req.uri, req.action)));
        }
    }

    ordered.sort_by_key(|(idx, _)| *idx);
    let total = ordered.len();
    ordered
        .into_iter()
        .enumerate()
        .map(|(n, (_, text))| format!("--- Batch [{}/{}] ---\n{text}", n + 1, total))
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn handle_chat_slash_command(
    input: &str,
    root: &Path,
    ctx: &mut ContextMap,
    history: &mut Vec<ChatMessage>,
    policy: SafetyPolicy,
) -> bool {
    let project_root = Path::new(&ctx.root);
    match input {
        "/quit" | "/exit" | "exit" | "quit" => return true,
        "/targets" => {
            println!("{}", ctx.to_prompt_context());
            return true;
        }
        "/memory" => {
            let mem = format_memory_for_prompt(project_root);
            if mem.is_empty() {
                println!("No saved project memory yet. Use `tapy remember \"...\"`.\n");
            } else {
                println!("{mem}");
            }
            return true;
        }
        "/resniff" => {
            *ctx = sniff_all(root, SniffOptions::default());
            history.clear();
            println!(
                "\x1b[2mResniffed {} target(s) in {:.1}ms.\x1b[0m\n",
                ctx.targets.len(),
                ctx.total_elapsed.as_secs_f64() * 1000.0
            );
            return true;
        }
        _ => {}
    }

    if let Some(rest) = input.strip_prefix("/checkpoint") {
        let msg = rest.trim();
        let label = if msg.is_empty() {
            "chat checkpoint"
        } else {
            msg
        };
        let home = crate::memory::tapy_home();
        match crate::shadow::create_checkpoint_in(&home, project_root, label, "chat") {
            Ok(Some(c)) => println!(
                "\x1b[1;32m✓\x1b[0m Saved Shadow Git checkpoint \x1b[1m{}\x1b[0m (\"{}\")\n",
                c.short_sha, c.message
            ),
            Ok(None) => println!("\x1b[2mNo changes since last checkpoint.\x1b[0m\n"),
            Err(e) => eprintln!("\x1b[1;31merror:\x1b[0m {e}\n"),
        }
        return true;
    }

    if let Some(rest) = input.strip_prefix("/diff") {
        let home = crate::memory::tapy_home();
        let filter_path = rest.trim();
        let file_buf = if filter_path.is_empty() {
            None
        } else {
            let p = std::path::PathBuf::from(filter_path);
            Some(if p.is_absolute() {
                p
            } else {
                project_root.join(p)
            })
        };
        match crate::shadow::shadow_diff_in(&home, project_root, None, file_buf.as_deref()) {
            Ok(diff) if diff.trim().is_empty() => {
                println!("\x1b[2mNo changes since last checkpoint.\x1b[0m\n")
            }
            Ok(diff) => println!("{diff}\n"),
            Err(e) => eprintln!("\x1b[1;31merror:\x1b[0m {e}\n"),
        }
        return true;
    }

    if input == "/undo" || input.starts_with("/undo ") {
        let home = crate::memory::tapy_home();
        let commits = crate::shadow::shadow_log_in(&home, project_root, 6);
        let snaps = crate::audit::list_undo_snapshots();
        println!("\x1b[1;36mUndo Timeline\x1b[0m ({}):", project_root.display());
        for c in &commits {
            println!("  \x1b[33m{}\x1b[0m  {}", c.short_sha, c.message);
        }
        for s in snaps.iter().take(5) {
            println!("  \x1b[36m{}\x1b[0m  [{}] {}", s.id, s.storage, s.label);
        }
        println!("\x1b[2mTip: run `tapy undo` or `tapy undo <file> -p` to restore.\x1b[0m\n");
        return true;
    }

    if let Some(rest) = input.strip_prefix("/audit") {
        let limit = rest.trim().parse::<usize>().unwrap_or(10).clamp(1, 50);
        let entries = crate::audit::read_audit_entries();
        let start = entries.len().saturating_sub(limit);
        for e in &entries[start..] {
            println!("  {}", crate::audit::format_audit_line(e));
        }
        if entries.is_empty() {
            println!("  \x1b[2m(no audit entries yet)\x1b[0m");
        }
        println!();
        return true;
    }

    if let Some(rest) = input.strip_prefix("/run") {
        let name = rest.trim();
        if let Some(create_rest) = name
            .strip_prefix("--create")
            .or_else(|| name.strip_prefix("create"))
        {
            match crate::workflow::run_ai_workflow_builder(
                project_root,
                create_rest.trim(),
                false,
                policy.auto_approve_mutate,
            ) {
                Ok(_) => println!(),
                Err(e) => eprintln!("\x1b[1;31merror:\x1b[0m {e}\n"),
            }
            return true;
        }
        if name.is_empty() {
            let wfs = crate::workflow::list_workflows(project_root);
            let ext = crate::taskfiles::discover_external_tasks(project_root);
            if wfs.is_empty() && ext.is_empty() {
                println!(
                    "No workflows or project tasks found. Create one with `/run --create <desc>` or `tapy run --init deploy-check`.\n"
                );
            } else {
                for (wname, desc, _, scope) in wfs {
                    println!("  [{scope}] {wname} — {desc}");
                }
                for t in ext.iter().take(25) {
                    println!("  [{}] {} — {}", t.source, t.qualified, t.description);
                }
                println!();
            }
            return true;
        }
        match crate::workflow::resolve_any_workflow(name, project_root).and_then(|spec| {
            let opts = crate::workflow::WorkflowRunOptions::default();
            crate::workflow::execute_workflow(&spec, project_root, policy, &opts)
        }) {
            Ok(report) => println!("{}\n", report.format_text()),
            Err(e) => eprintln!("\x1b[1;31merror:\x1b[0m {e}\n"),
        }
        return true;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_json;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn execute_batch_calls_runs_parallel_reads_and_preserves_order() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("tapy_batch_{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let f1 = dir.join("a.txt");
        let f2 = dir.join("b.txt");
        std::fs::write(&f1, "alpha-content\n").unwrap();
        std::fs::write(&f2, "beta-content\n").unwrap();

        let ctx = sniff_all(&dir, SniffOptions::default());
        let reg = DriverRegistry::default();
        let policy = SafetyPolicy {
            auto_approve_mutate: false,
            allow_destructive: false,
            non_interactive: true,
        };
        let raw_calls = format!(
            r#"[
              {{"tool":"act","uri":"file://{}","action":"head","payload":"5"}},
              {{"tool":"act","uri":"file://{}","action":"head","payload":"5"}},
              {{"tool":"act","uri":"file://{}","action":"append","payload":"nope"}}
            ]"#,
            f1.display().to_string().replace('\\', "\\\\"),
            f2.display().to_string().replace('\\', "\\\\"),
            f1.display().to_string().replace('\\', "\\\\"),
        );
        let calls = parse_json(&raw_calls).unwrap().as_array().unwrap().to_vec();
        let mut seen = HashSet::new();
        let out = execute_batch_calls(&ctx, &dir, &reg, policy, &calls, &mut seen);

        let pos_a = out.find("alpha-content").expect("should contain a.txt output");
        let pos_b = out.find("beta-content").expect("should contain b.txt output");
        assert!(pos_a < pos_b, "batch output must preserve original call order");
        assert!(
            out.contains("ACTION ERROR") && out.contains("Blocked MUTATE"),
            "non-read call inside batch must remain safety-gated"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extracts_then_final_and_detects_batch_failures() {
        let cmd_with_final = parse_json(
            r#"{"tool":"act","uri":"apple://notes","action":"create","payload":"T | B","then_final":"Saved note T."}"#,
        )
        .unwrap();
        assert_eq!(
            extract_then_final(&cmd_with_final).as_deref(),
            Some("Saved note T.")
        );

        let cmd_empty = parse_json(r#"{"tool":"act","then_final":"   "}"#).unwrap();
        assert_eq!(extract_then_final(&cmd_empty), None);

        assert!(batch_output_succeeded(
            "--- Batch [1/1] ---\n[act file:///a -> head]\nACTION RESULT (ok=true, tier=read):\nhi"
        ));
        assert!(!batch_output_succeeded(
            "--- Batch [1/1] ---\n[act file:///a -> append]\nACTION ERROR: Blocked MUTATE"
        ));
        assert!(!batch_output_succeeded(
            "--- Batch [1/1] ---\n[act web:// -> click]\nACTION RESULT (ok=false, tier=mutate):\nfailed"
        ));
    }
}

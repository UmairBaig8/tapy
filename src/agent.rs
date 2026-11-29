use std::io::{self, Write};
use std::path::Path;

use crate::drivers::{ActionRequest, DriverRegistry, SafetyPolicy};
use crate::json::extract_json_object;
use crate::llm::{ChatMessage, LlmBackend};
use crate::memory::{append_history, format_memory_for_prompt, remember_note};
use crate::model::ContextMap;
use crate::sniffers::{sniff_all, SniffOptions};
use crate::spinner::Spinner;

const MAX_TOOL_STEPS: usize = 8;

/// Runs a single natural-language turn with lazy target binding, project memory, optional specialist persona/skill, and 3-tier safety gating.
pub fn run_turn(
    backend: &LlmBackend,
    ctx: &ContextMap,
    registry: &DriverRegistry,
    policy: SafetyPolicy,
    history: &mut Vec<ChatMessage>,
    user_input: &str,
    extra_persona: Option<&str>,
) -> Result<String, String> {
    let root_path = Path::new(&ctx.root);
    if history.is_empty() {
        history.push(ChatMessage::system(build_system_prompt(
            ctx,
            root_path,
            extra_persona,
        )));
    }
    history.push(ChatMessage::user(user_input));

    for step in 0..MAX_TOOL_STEPS {
        let spin_label = if step == 0 {
            format!("thinking with {}…", backend.label)
        } else {
            format!("reasoning with {} (step {})…", backend.label, step + 1)
        };
        let spinner = Spinner::start(spin_label);
        let raw_reply = backend.complete(history);
        spinner.stop();
        let raw_reply = raw_reply?;
        history.push(ChatMessage::assistant(raw_reply.clone()));

        let Some(cmd) = extract_json_object(&raw_reply) else {
            let answer = raw_reply.trim().to_string();
            let _ = append_history(root_path, user_input, &answer);
            return Ok(answer);
        };

        let tool = cmd.get_str("tool").unwrap_or("final");
        match tool {
            "final" => {
                let answer = cmd
                    .get_str("answer")
                    .map(String::from)
                    .unwrap_or_else(|| raw_reply.trim().to_string());
                let _ = append_history(root_path, user_input, &answer);
                return Ok(answer);
            }
            "remember" => {
                let note = cmd.get_str("note").unwrap_or("").trim();
                eprintln!("\x1b[2m  ↳ [mem]  remember \"{note}\"\x1b[0m");
                let obs = match remember_note(root_path, note) {
                    Ok(path) => format!("Saved memory note to {}", path.display()),
                    Err(e) => format!("MEMORY ERROR: {e}"),
                };
                history.push(ChatMessage::user(format!("TOOL RESULT:\n{obs}")));
            }
            "introspect" => {
                let raw_uri = cmd.get_str("uri").unwrap_or("");
                let uri = ctx.resolve_uri(raw_uri);
                eprintln!("\x1b[2m  ↳ [bind] introspect {uri}\x1b[0m");
                let obs = match registry.introspect(&uri) {
                    Ok(info) => info.format_for_llm(),
                    Err(e) => format!("INTROSPECT ERROR for {uri}: {e}"),
                };
                history.push(ChatMessage::user(format!("TOOL RESULT:\n{obs}")));
            }
            "act" => {
                let raw_uri = cmd.get_str("uri").unwrap_or("");
                let uri = ctx.resolve_uri(raw_uri);
                let action = cmd.get_str("action").unwrap_or("").to_string();
                let payload = cmd.get_str("payload").unwrap_or("").to_string();
                let req = ActionRequest {
                    uri: uri.clone(),
                    action: action.clone(),
                    payload,
                };
                eprintln!("\x1b[2m  ↳ [act]  {uri} -> {action}\x1b[0m");
                let obs = match registry.execute(&req, policy) {
                    Ok(res) => format!(
                        "ACTION RESULT (ok={}, tier={}):\n{}",
                        res.ok, res.tier, res.output
                    ),
                    Err(e) => format!("ACTION ERROR: {e}"),
                };
                history.push(ChatMessage::user(format!("TOOL RESULT:\n{obs}")));
            }
            other => {
                history.push(ChatMessage::user(format!(
                    "Unknown tool '{other}'. Respond using JSON with tool = 'introspect', 'act', 'remember', or 'final'."
                )));
            }
        }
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

    println!(
        "\x1b[1;36mtapy chat\x1b[0m \x1b[2m· {} ({}) · {} target(s) sniffed in {:.1}ms\x1b[0m",
        backend.label,
        backend.model,
        ctx.targets.len(),
        ctx.total_elapsed.as_secs_f64() * 1000.0
    );
    println!("\x1b[2mCommands: /targets · /memory · /resniff · /quit\x1b[0m\n");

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
        match input {
            "/quit" | "/exit" | "exit" | "quit" => break,
            "/targets" => {
                println!("{}", ctx.to_prompt_context());
                continue;
            }
            "/memory" => {
                let mem = format_memory_for_prompt(Path::new(&ctx.root));
                if mem.is_empty() {
                    println!("No saved project memory yet. Use `tapy remember \"...\"`.\n");
                } else {
                    println!("{mem}");
                }
                continue;
            }
            "/resniff" => {
                ctx = sniff_all(root, SniffOptions::default());
                history.clear();
                println!(
                    "\x1b[2mResniffed {} target(s) in {:.1}ms.\x1b[0m\n",
                    ctx.targets.len(),
                    ctx.total_elapsed.as_secs_f64() * 1000.0
                );
                continue;
            }
            _ => {}
        }

        match run_turn(
            &backend,
            &ctx,
            &registry,
            policy,
            &mut history,
            input,
            extra_persona,
        ) {
            Ok(answer) => println!("\n{answer}\n"),
            Err(err) => eprintln!("\x1b[1;31merror:\x1b[0m {err}\n"),
        }
    }

    Ok(())
}

fn build_system_prompt(ctx: &ContextMap, root: &Path, extra_persona: Option<&str>) -> String {
    let mem = format_memory_for_prompt(root);
    let mem_section = if mem.is_empty() {
        String::new()
    } else {
        format!("\n{mem}")
    };
    let persona_section = match extra_persona {
        Some(p) if !p.trim().is_empty() => format!("\n{p}\n"),
        _ => String::new(),
    };

    format!(
        "You are tapy, a fast universal sidecar agent that sits beside any local target (workspaces, git repos, databases, APIs, external MCP servers, projects, CLIs, hardware, apps, macOS system) and talks to it for the user.\n\
         \n\
         {context}{mem_section}{persona_section}\n\
         INSTRUCTIONS:\n\
         - Always respond with a SINGLE JSON object (no extra prose outside JSON).\n\
         - Lazily inspect a target BEFORE acting on it if you don't know its schema/endpoints/files:\n\
           {{\"tool\": \"introspect\", \"uri\": \"<exact URI from context map>\"}}\n\
         - Execute an action on a target:\n\
           {{\"tool\": \"act\", \"uri\": \"<URI>\", \"action\": \"<action>\", \"payload\": \"<args/sql/body>\"}}\n\
           Examples:\n\
           * Workspace: uri=\"workspace:///...\", action=\"find\", payload=\"tauri sqlite\"\n\
           * Workspace: uri=\"workspace:///...\", action=\"dirty\", payload=\"\"\n\
           * Workspace: uri=\"workspace:///...\", action=\"bloat\", payload=\"\"\n\
           * Git:       uri=\"git:///...\", action=\"diff\", payload=\"--stat\"\n\
           * SQLite:    uri=\"db://sqlite:///...\", action=\"query\", payload=\"SELECT * FROM users LIMIT 10\"\n\
           * HTTP:      uri=\"http://127.0.0.1:8000\", action=\"GET /health\", payload=\"\"\n\
           * Ext MCP:   uri=\"mcp://<server_name>\", action=\"<mcp_tool_name>\", payload=\"{{\\\"arg\\\":\\\"val\\\"}}\"\n\
           * Browser:   uri=\"cdp://127.0.0.1:9222\", action=\"read_dom\" | \"click\" | \"fill\" | \"navigate\" | \"eval\", payload=\"...\"\n\
           * Serial/HW: uri=\"serial:///dev/cu.usbmodem14101\", action=\"read\" | \"send\", payload=\"baud=9600 secs=2\"\n\
           * Sketch:    uri=\"hardware://sketch/...\", action=\"read\" | \"compile\" | \"upload\", payload=\"\"\n\
           * Desktop:   uri=\"app://com.google.Chrome\", action=\"active_tab\" | \"read_page\" | \"click_page\" | \"fill_page\" | \"eval_js\" | \"ui_tree\" | \"menus\" | \"click\" | \"menu\" | \"type\" | \"shortcut\", payload=\"...\"\n\
           * System/HW: uri=\"sys://macos\", action=\"info\" | \"mouse_pos\" | \"mouse_move\" | \"mouse_click\" | \"mouse_double_click\" | \"mouse_right_click\" | \"mouse_scroll\" | \"type\" | \"shortcut\" | \"volume\" | \"set_volume\" | \"mute\" | \"unmute\" | \"battery\" | \"clipboard\" | \"clipboard_set\" | \"accessories\" | \"dark_mode\" | \"notify\" | \"screenshot\" | \"sleep\" | \"lock\", payload=\"...\"\n\
           * CLI:       uri=\"cli://git\", action=\"run\", payload=\"status -s\"\n\
           * Project:   uri=\"project://rust/...\", action=\"read\" | \"scripts\" | \"run_script\" | \"write\", payload=\"...\"\n\
         - Save a lasting project-specific fact to local memory when the user asks you to remember something:\n\
           {{\"tool\": \"remember\", \"note\": \"<concise fact>\"}}\n\
         - You may bridge MULTIPLE targets in one turn (e.g. compare `git://` diff with `http://` and `db://`).\n\
         - Browser media tip: Chrome autoplay policy allows JS `pause()` but often blocks `video.play()` without a real OS user gesture; to PLAY/resume video in Chrome/YouTube, prefer focusing the browser and sending a real OS shortcut (e.g. `app://com.google.Chrome` action `shortcut` payload `k` or `space`), and always verify state before claiming success.\n\
         - When you have enough information to answer clearly and concisely:\n\
           {{\"tool\": \"final\", \"answer\": \"<clear helpful answer>\"}}\n\
         - Never fabricate data; always introspect or act first when asked about real state.",
        context = ctx.to_prompt_context(),
        mem_section = mem_section,
        persona_section = persona_section
    )
}

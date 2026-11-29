use crate::llm::{prompt_brain_permission, LlmBackend, ProviderKind};
use crate::memory::{
    config_path, load_config, record_approved_brain, set_auto_approve_mutate, set_default_model,
    tapy_home,
};

/// Zero-config setup: detects installed AI CLIs (`agy`, `claude`, `codex`, `gemini`, `opencode`),
/// local LLM runtimes (`ollama`, `lmstudio`), and cloud API keys — and lets you authorize one with 1 keypress.
pub fn run_setup(args: &[String]) {
    if let Some(pos) = args.iter().position(|a| a == "--model") {
        let Some(model) = args.get(pos + 1) else {
            eprintln!("Usage: tapy setup --model <model_id|default>");
            std::process::exit(1);
        };
        let val = if model == "default" || model == "clear" {
            None
        } else {
            Some(model.clone())
        };
        match set_default_model(val.clone()) {
            Ok(p) => match val {
                Some(m) => println!(
                    "\x1b[1;32m✓\x1b[0m Saved default model \x1b[1m{m}\x1b[0m in {}",
                    p.display()
                ),
                None => println!(
                    "\x1b[1;32m✓\x1b[0m Cleared model override in {}",
                    p.display()
                ),
            },
            Err(e) => {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.iter().any(|a| a == "--auto-approve") {
        match set_auto_approve_mutate(true) {
            Ok(p) => println!(
                "\x1b[1;32m✓\x1b[0m Enabled auto-approve for MUTATE actions in {} (DESTRUCTIVE actions still require CONFIRM).",
                p.display()
            ),
            Err(e) => {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.iter().any(|a| a == "--require-confirm") {
        match set_auto_approve_mutate(false) {
            Ok(p) => println!(
                "\x1b[1;32m✓\x1b[0m Restored [y/N] prompts for MUTATE actions in {}.",
                p.display()
            ),
            Err(e) => {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(pos) = args.iter().position(|a| a == "--use") {
        let Some(chosen) = args.get(pos + 1) else {
            eprintln!("Usage: tapy setup --use <brain_id>");
            std::process::exit(1);
        };
        let all = LlmBackend::discover_all();
        if !all.iter().any(|b| b.id == *chosen) {
            eprintln!(
                "\x1b[1;31merror:\x1b[0m brain '{}' not detected. Available: {}",
                chosen,
                all.iter()
                    .map(|b| b.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            std::process::exit(1);
        }
        match record_approved_brain(chosen, true) {
            Ok(path) => {
                println!(
                    "\x1b[1;32m✓\x1b[0m Authorized \x1b[1m{chosen}\x1b[0m as default brain ({})",
                    path.display()
                );
            }
            Err(e) => {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    let interactive = args.iter().any(|a| a == "--choose" || a == "-i");

    println!("\x1b[1;36mtapy setup\x1b[0m — zero-config environment & AI brain check\n");

    let all = LlmBackend::discover_all();
    let cfg = load_config();

    println!("\x1b[1m1. Installed AI CLIs (zero API key needed):\x1b[0m");
    let mut cli_count = 0usize;
    for b in all
        .iter()
        .filter(|b| matches!(b.provider, ProviderKind::InstalledCli { .. }))
    {
        cli_count += 1;
        let tag = if cfg.brain.as_deref() == Some(b.id.as_str()) {
            " \x1b[1;32m[default]\x1b[0m"
        } else {
            ""
        };
        println!("   \x1b[32m✓\x1b[0m {:<18} ({}) — {}{tag}", b.label, b.id, b.detail);
    }
    if cli_count == 0 {
        println!("   \x1b[2m· None detected on PATH (supports agy, claude, codex, gemini, opencode)\x1b[0m");
    }

    println!("\n\x1b[1m2. Local LLM runtimes & Cloud API keys:\x1b[0m");
    let mut api_count = 0usize;
    for b in all
        .iter()
        .filter(|b| !matches!(b.provider, ProviderKind::InstalledCli { .. }))
    {
        api_count += 1;
        let tag = if cfg.brain.as_deref() == Some(b.id.as_str()) {
            " \x1b[1;32m[default]\x1b[0m"
        } else {
            ""
        };
        println!(
            "   \x1b[32m✓\x1b[0m {:<18} ({}) — {} [model: {}]{tag}",
            b.label, b.id, b.detail, b.model
        );
    }
    if api_count == 0 {
        println!("   \x1b[2m· No active Ollama/LM Studio port or cloud API env key\x1b[0m");
    }

    println!("\n\x1b[1m3. Built-in Sniffers, Drivers & Local Memory:\x1b[0m");
    println!("   \x1b[32m✓\x1b[0m 7 sniffers  (folder, git, ports, hardware, mcp, app, cli) + project-root resolver");
    println!("   \x1b[32m✓\x1b[0m 11 drivers  (workspace, git, sqlite, http, browser/cdp, serial, app, system/mouse, mcp-client, cli, project)");
    println!("   \x1b[32m✓\x1b[0m Agents Hub  (`tapy hub add wshobson/agents` · runtime Git agents & skills)");
    println!("   \x1b[32m✓\x1b[0m Floating UI (`tapy dock [--web]` · native macOS NSPanel + WKWebView sidecar)");
    println!("   \x1b[32m✓\x1b[0m Voice mode  (`tapy listen [--ptt|--once|--quiet|-y]` · native macOS Speech + TTS)");
    println!("   \x1b[32m✓\x1b[0m MCP & skill (`tapy mcp` stdio server + `tapy skill`)");
    println!(
        "   \x1b[32m✓\x1b[0m Memory home ({} · config: {})",
        tapy_home().display(),
        config_path().display()
    );

    println!();
    if interactive && !all.is_empty() {
        let _ = prompt_brain_permission(&all);
        return;
    }

    if let Some(ref saved) = cfg.brain {
        if all.iter().any(|b| b.id == *saved) {
            println!("\x1b[1;32mReady!\x1b[0m Authorized default brain: \x1b[1m{saved}\x1b[0m");
            println!("Try: \x1b[1mtapy \"what is this project?\"\x1b[0m or \x1b[1mtapy chat\x1b[0m");
            return;
        }
    }

    if !all.is_empty() {
        let first = &all[0];
        println!(
            "\x1b[1;32mDetected {} ready AI brain(s)!\x1b[0m Run \x1b[1mtapy \"your question\"\x1b[0m (it will ask one-time permission),",
            all.len()
        );
        println!(
            "or authorize now with: \x1b[1mtapy setup --use {}\x1b[0m  (or \x1b[1mtapy setup --choose\x1b[0m)",
            first.id
        );
    } else {
        println!("\x1b[33mNo AI brain detected yet:\x1b[0m install/login to agy/claude/codex/gemini/opencode,");
        println!("start Ollama locally, or export an API key. Offline commands (`tapy`, `tapy radar`, `tapy find`, `tapy bloat`) work right now!");
    }
}

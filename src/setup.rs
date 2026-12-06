#[cfg(target_os = "macos")]
use std::env;
use std::io::{self, IsTerminal, Write};
#[cfg(target_os = "macos")]
use std::path::PathBuf;

use crate::dock;
use crate::llm::{LlmBackend, ProviderKind, TaskIntent};
use crate::memory::{
    config_path, load_config, record_approved_brain, reset_brain_routing, save_brain_routing,
    set_auto_approve_mutate, set_default_model, tapy_home,
};

/// Zero-config interactive setup: detects Apple Intelligence, Ollama models (e.g. phi4, llama),
/// installed AI CLIs (`agy`, `claude`, `codex`, `gemini`, `opencode`, `command-code`, `hermes`,
/// `goose`, `amp`), and cloud API keys — and configures Smart Auto or custom multi-brain routing
/// right inside bare `tapy setup` (no extra `--choose` flag needed!).
pub fn run_setup(args: &[String]) {
    if args.iter().any(|a| a == "--reset") {
        match reset_brain_routing() {
            Ok(p) => println!(
                "\x1b[1;32m✓\x1b[0m Reset brain routing to zero-config \x1b[1mSmart Auto\x1b[0m ({})",
                p.display()
            ),
            Err(e) => {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
        }
        return;
    }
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
            eprintln!("Usage: tapy setup --use <brain_id|auto>");
            std::process::exit(1);
        };
        let all = LlmBackend::discover_all();
        if chosen.eq_ignore_ascii_case("auto") {
            let ids: Vec<String> = all.iter().map(|b| b.id.clone()).collect();
            match save_brain_routing("auto", None, None, None, None, &ids) {
                Ok(p) => println!(
                    "\x1b[1;32m✓\x1b[0m Enabled zero-config \x1b[1mSmart Auto\x1b[0m routing ({})",
                    p.display()
                ),
                Err(e) => {
                    eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                    std::process::exit(1);
                }
            }
            return;
        }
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
                    "\x1b[1;32m✓\x1b[0m Set \x1b[1m{chosen}\x1b[0m as primary brain ({})",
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

    let status_only = args.iter().any(|a| a == "--status" || a == "--non-interactive");
    let force_interactive = args.iter().any(|a| a == "--choose" || a == "-i");
    let is_tty = io::stdin().is_terminal() && io::stdout().is_terminal();

    println!("\x1b[1;36mtapy setup\x1b[0m — zero-config environment & multi-brain check\n");

    let all = LlmBackend::discover_all();
    let cfg = load_config();
    let newly_detected = LlmBackend::find_newly_detected(&all, &cfg);

    println!("\x1b[1m1. Installed AI CLIs (zero API key needed):\x1b[0m");
    let mut cli_count = 0usize;
    for b in all
        .iter()
        .filter(|b| matches!(b.provider, ProviderKind::InstalledCli { .. }))
    {
        cli_count += 1;
        let new_tag = if newly_detected.iter().any(|id| id == &b.id) {
            " \x1b[1;36m[NEW]\x1b[0m"
        } else {
            ""
        };
        println!("   \x1b[32m✓\x1b[0m {:<18} ({}) — {}{new_tag}", b.label, b.id, b.detail);
    }
    if cli_count == 0 {
        println!("   \x1b[2m· None detected on PATH (supports agy, claude, codex, gemini, opencode, command-code, hermes, goose, amp, or TAPY_CLI_CMD)\x1b[0m");
    }

    println!("\n\x1b[1m2. Local LLM runtimes (Apple Intelligence, Ollama, LM Studio) & Cloud API keys:\x1b[0m");
    let mut api_count = 0usize;
    for b in all
        .iter()
        .filter(|b| !matches!(b.provider, ProviderKind::InstalledCli { .. }))
    {
        api_count += 1;
        let new_tag = if newly_detected.iter().any(|id| id == &b.id) {
            " \x1b[1;36m[NEW]\x1b[0m"
        } else {
            ""
        };
        println!(
            "   \x1b[32m✓\x1b[0m {:<18} ({}) — {} [model: {}]{new_tag}",
            b.label, b.id, b.detail, b.model
        );
    }
    if api_count == 0 {
        println!("   \x1b[2m· No active Apple Intelligence, Ollama/LM Studio port, or cloud API key\x1b[0m");
    }

    println!("\n\x1b[1m3. Built-in Sniffers, Drivers & Local Memory:\x1b[0m");
    println!("   \x1b[32m✓\x1b[0m 7 sniffers  (folder, git, ports, hardware, mcp, app, cli) + project-root resolver");
    let custom_count = crate::drivers::custom::load_custom_drivers().len();
    println!(
        "   \x1b[32m✓\x1b[0m 23 drivers  (workspace, git, github, sqlite, postgres, redis, mqtt, docker, k8s, aws, ssh, proc, net, file, apple, http, browser/cdp, serial, app, system/mouse, mcp-client, cli, project)"
    );
    println!(
        "   \x1b[32m✓\x1b[0m Custom ext  ({} user driver(s) in ~/.tapy/drivers/ · AI builder: `tapy drivers --create`)",
        custom_count
    );
    println!("   \x1b[32m✓\x1b[0m Watch mode  (`tapy watch <target> [--every 10s] [--on \"rule\"]` · $0 idle diffing)");
    println!("   \x1b[32m✓\x1b[0m Vision mode (`tapy see \"what's on my screen?\"` · native screencapture + multimodal)");
    println!("   \x1b[32m✓\x1b[0m Agents Hub  (`tapy hub add wshobson/agents` · runtime Git agents & skills)");
    let autostart_status = if cfg!(target_os = "macos") {
        if dock::is_autostart_enabled() {
            "autostart ON"
        } else {
            "enable login autostart: `tapy dock --autostart`"
        }
    } else {
        "web mode via `tapy dock --web`"
    };
    let saved_hk = dock::hotkey_display(&dock::resolve_hotkey(None));
    println!(
        "   \x1b[32m✓\x1b[0m Floating UI (`tapy dock` · Menu Bar + {saved_hk} · {autostart_status})"
    );
    println!("   \x1b[32m✓\x1b[0m Voice mode  (`tapy listen [--ptt|--once|--quiet|-y]` · native macOS Speech + TTS)");
    let cwd = std::env::current_dir().ok();
    let setup_shadow = if !status_only {
        cwd.as_deref().and_then(crate::shadow::auto_baseline_for_setup)
    } else {
        None
    };
    let shadow_mode = if cfg.shadow_undo == Some(false) {
        "auto OFF (`shadow_undo = false`)".to_string()
    } else if let Some(ref c) = setup_shadow {
        format!(
            "auto ON — baseline {} ready for {} · real .git untouched",
            c.short_sha,
            c.root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("project")
        )
    } else {
        "auto ON — shadow Git + 0-byte CoW · real .git untouched".to_string()
    };
    println!("   \x1b[32m✓\x1b[0m Native Undo ({shadow_mode})");
    println!("   \x1b[32m✓\x1b[0m MCP & self  (`tapy mcp` · `tapy skill` · `tapy update`)");
    println!(
        "   \x1b[32m✓\x1b[0m Memory home ({} · config: {})",
        tapy_home().display(),
        config_path().display()
    );

    println!();
    if all.is_empty() {
        println!("\x1b[33mNo AI brain detected yet:\x1b[0m install/login to agy/claude/codex/gemini/command-code/hermes,");
        println!("start Ollama locally (`ollama pull phi4`), or export an API key. Offline commands (`tapy`, `tapy radar`, `tapy find`, `tapy bloat`) work right now!");
        return;
    }

    let quick_ranked = LlmBackend::rank_for_task(&all, &cfg, TaskIntent::Quick);
    let coding_ranked = LlmBackend::rank_for_task(&all, &cfg, TaskIntent::Coding);
    let vision_ranked = LlmBackend::rank_for_task(&all, &cfg, TaskIntent::Vision);
    let active_mode = cfg.brain_mode.as_deref().unwrap_or("auto");

    println!(
        "\x1b[1mActive Routing ({active_mode}):\x1b[0m quick/watch -> \x1b[1;36m{}\x1b[0m · coding -> \x1b[1;36m{}\x1b[0m · vision -> \x1b[1;36m{}\x1b[0m \x1b[2m(+ automatic fallback)\x1b[0m",
        quick_ranked[0].id, coding_ranked[0].id, vision_ranked[0].id
    );

    if !status_only && (is_tty || force_interactive) {
        println!();
        let _ = run_interactive_brain_routing(&all);
        prompt_optional_menubar_autostart();
    } else {
        println!(
            "\x1b[2mRun `tapy setup` interactively in your terminal to customize routing or reset priorities.\x1b[0m"
        );
    }
}

/// Interactive zero-flag routing wizard invoked directly by `tapy setup` and optionally by `tapy update`.
pub fn run_interactive_brain_routing(all: &[LlmBackend]) -> Result<(), String> {
    if all.is_empty() {
        return Ok(());
    }
    let auto_cfg = crate::memory::TapyConfig {
        brain_mode: Some("auto".into()),
        ..Default::default()
    };
    let auto_quick = LlmBackend::rank_for_task(all, &auto_cfg, TaskIntent::Quick);
    let auto_coding = LlmBackend::rank_for_task(all, &auto_cfg, TaskIntent::Coding);
    let all_ids: Vec<String> = all.iter().map(|b| b.id.clone()).collect();

    println!(
        "\x1b[1mHow should tapy use your {} detected brain(s)?\x1b[0m",
        all.len()
    );
    println!(
        "  \x1b[1;36m[1]\x1b[0m Smart Auto \x1b[32m(Recommended)\x1b[0m — \x1b[1m{}\x1b[0m for quick/watch · \x1b[1m{}\x1b[0m for coding & vision (auto-fallback)",
        auto_quick[0].id, auto_coding[0].id
    );
    println!("  \x1b[1;36m[2]\x1b[0m Custom chains — pick 1 or multiple comma-separated brains per lane (Quick, Coding, Vision)");
    println!("  \x1b[1;36m[3]\x1b[0m Single primary brain for everything (still auto-falls back if offline/vision)");
    eprint!("\nChoice [1-3, Enter = Smart Auto, q = skip]: ");
    let _ = io::stderr().flush();

    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("failed reading input: {e}"))?;
    let ans = line.trim().to_ascii_lowercase();
    if ans == "q" || ans == "n" || ans == "skip" {
        return Ok(());
    }

    match ans.as_str() {
        "" | "1" | "auto" => {
            let p = save_brain_routing("auto", None, None, None, None, &all_ids)?;
            println!(
                "\x1b[32m✓\x1b[0m Saved \x1b[1mSmart Auto\x1b[0m multi-brain routing ({})\n",
                p.display()
            );
        }
        "2" | "split" => {
            print_numbered_brains(all);
            println!("  \x1b[2mTip: pick one number (e.g. `2`) or an ordered fallback chain (e.g. `2,3,5`).\x1b[0m\n");
            let auto_vision = LlmBackend::rank_for_task(all, &auto_cfg, TaskIntent::Vision);
            let fast = pick_brain_chain(all, "Quick / local / watch", &auto_quick[0].id)?;
            let coding = pick_brain_chain(all, "Coding / diffs / infra", &auto_coding[0].id)?;
            let vision = pick_brain_chain(all, "Vision (tapy see)", &auto_vision[0].id)?;
            let first_coding = coding.split(',').next().unwrap_or(&auto_coding[0].id).to_string();
            let p = save_brain_routing(
                "split",
                Some(fast.clone()),
                Some(coding.clone()),
                Some(vision.clone()),
                Some(first_coding),
                &all_ids,
            )?;
            println!(
                "\x1b[32m✓\x1b[0m Saved multi-brain chains:\n    quick  -> \x1b[1m{}\x1b[0m\n    coding -> \x1b[1m{}\x1b[0m\n    vision -> \x1b[1m{}\x1b[0m\n    \x1b[2m({})\x1b[0m\n",
                fast.replace(',', " -> "),
                coding.replace(',', " -> "),
                vision.replace(',', " -> "),
                p.display()
            );
        }
        "3" | "single" => {
            print_numbered_brains(all);
            let chosen = pick_brain_chain(all, "Primary brain (or ordered chain, e.g. 2,3)", &auto_coding[0].id)?;
            let p = save_brain_routing(
                "single",
                None,
                None,
                None,
                Some(chosen.clone()),
                &all_ids,
            )?;
            println!(
                "\x1b[32m✓\x1b[0m Saved \x1b[1m{}\x1b[0m (+ automatic fallback) ({})\n",
                chosen.replace(',', " -> "),
                p.display()
            );
        }
        other => {
            println!("Kept current configuration (unrecognized option '{other}').\n");
        }
    }
    Ok(())
}

fn print_numbered_brains(all: &[LlmBackend]) {
    println!();
    for (idx, b) in all.iter().enumerate() {
        println!(
            "  \x1b[1m[{}]\x1b[0m {:<18} \x1b[2m({} · {})\x1b[0m",
            idx + 1,
            b.label,
            b.id,
            b.detail
        );
    }
    println!();
}

/// Parses either a single pick (`2`, `agy`) or a comma/space-separated priority chain (`2,3,5` -> `agy,codex,command-code`).
fn pick_brain_chain(
    all: &[LlmBackend],
    label: &str,
    default_id: &str,
) -> Result<String, String> {
    let default_idx = all.iter().position(|b| b.id == default_id).unwrap_or(0);
    eprint!(
        "{label} [1-{}, comma-list ok, Enter = {} ({})]: ",
        all.len(),
        default_idx + 1,
        all[default_idx].id
    );
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("failed reading input: {e}"))?;
    let t = line.trim();
    if t.is_empty() {
        return Ok(all[default_idx].id.clone());
    }
    let mut picked: Vec<String> = Vec::new();
    for part in t.split(|c: char| c == ',' || c.is_whitespace()) {
        let tok = part.trim();
        if tok.is_empty() {
            continue;
        }
        let found = if let Ok(n) = tok.parse::<usize>() {
            n.checked_sub(1).and_then(|i| all.get(i))
        } else {
            all.iter().find(|b| b.id.eq_ignore_ascii_case(tok))
        };
        if let Some(b) = found {
            if !picked.iter().any(|x| x == &b.id) {
                picked.push(b.id.clone());
            }
        }
    }
    if picked.is_empty() {
        Ok(all[default_idx].id.clone())
    } else {
        Ok(picked.join(","))
    }
}

fn prompt_optional_menubar_autostart() {
    #[cfg(not(target_os = "macos"))]
    {
        return;
    }

    #[cfg(target_os = "macos")]
    {
        if dock::is_autostart_enabled() {
            return;
        }
        let hk = dock::hotkey_display(&dock::resolve_hotkey(None));
        eprint!(
            "Start tapy in your macOS Menu Bar ({hk}) automatically on login? [y/N]: "
        );
        let _ = io::stderr().flush();
        let mut line = String::new();
        if io::stdin().read_line(&mut line).is_ok() {
            let ans = line.trim().to_ascii_lowercase();
            if ans == "y" || ans == "yes" {
                let home = env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                if let Err(e) = dock::install_autostart(&home, None) {
                    eprintln!("\x1b[33m!\x1b[0m Could not install autostart: {e}");
                }
            }
        }
    }
}

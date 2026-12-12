mod agent;
mod audit;
mod catalog;
mod context;
mod dock;
mod drivers;
mod json;
mod llm;
mod mcp;
mod memory;
mod model;
mod registry;
mod server;
mod setup;
mod shadow;
mod sniffers;
mod spinner;
mod tap;
mod taskfiles;
mod update;
mod vision;
mod voice;
mod watch;
mod workflow;
mod workspace;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use context::{resolve_context, ContextScope};
use drivers::{ActionRequest, DriverRegistry, SafetyPolicy};
use json::escape_json_str;
use llm::LlmBackend;
use memory::{
    clear_global_profile, clear_project_memory, estimate_tokens, format_memory_for_prompt,
    load_config, read_global_profile, read_project_notes, read_session_summaries, remember_global,
    remember_note,
};
use model::{ContextMap, TargetKind, TargetScope};
use sniffers::{sniff_all, ScopeFilter, SniffOptions};
use workspace::{
    format_bloat_text, format_radar_json, format_radar_text, format_search_text, scan_workspace,
    scan_workspace_cached, search_workspace,
};

enum OutputMode {
    Pretty,
    Json,
    Prompt,
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    if args.iter().any(|a| a == "-h" || a == "--help" || a == "help") {
        print_help();
        return;
    }

    match args.first().map(String::as_str) {
        None => run_sniff(&[]),
        Some("setup") => setup::run_setup(&args[1..]),
        Some("mcp") => {
            if let Err(err) = mcp::run_mcp_cmd(&args[1..]) {
                eprintln!("tapy mcp error: {err}");
                std::process::exit(1);
            }
        }
        Some("skill") => run_skill(&args[1..]),
        Some("hub") => run_hub_cmd(&args[1..]),
        Some("demo") | Some("demos") => registry::run_demo_cmd(&args[1..]),
        Some("drivers") => run_drivers_cmd(&args[1..]),
        Some("remember") => run_remember(&args[1..]),
        Some("memory") => run_memory(&args[1..]),
        Some("sniff") => run_sniff(&args[1..]),
        Some("radar") => run_radar(&args[1..]),
        Some("find") => run_find(&args[1..]),
        Some("bloat") => run_bloat(&args[1..]),
        Some("clean") => run_clean(&args[1..]),
        Some("inspect") => run_inspect(&args[1..]),
        Some("act") => run_act(&args[1..]),
        Some("discover") => workflow::run_discover_cmd(&args[1..]),
        Some("import") => workflow::run_import_cmd(&args[1..]),
        Some("run") | Some("workflow") | Some("workflows") => workflow::run_workflow_cmd(&args[1..]),
        Some("ask") => run_ask(&args[1..]),
        Some("chat") => run_chat(&args[1..]),
        Some("watch") => run_watch_cmd(&args[1..]),
        Some("see") | Some("vision") => run_see_cmd(&args[1..]),
        Some("update") | Some("upgrade") => run_update_cmd(&args[1..]),
        Some("dock") | Some("ui") => run_dock_cmd(&args[1..]),
        Some("listen") | Some("voice") => run_listen_cmd(&args[1..]),
        Some("speak") => run_speak_cmd(&args[1..]),
        Some("tap") => tap::run_tap_cmd(&args[1..]),
        Some("audit") => audit::run_audit_cmd(&args[1..]),
        Some("undo") => audit::run_undo_cmd(&args[1..]),
        Some("checkpoint") | Some("snap") => shadow::run_checkpoint_cmd(&args[1..]),
        Some("shadow") => shadow::run_shadow_cmd(&args[1..]),
        Some("-y") | Some("--yes") | Some("--agent") | Some("--skill") => run_ask(&args),
        Some(first) if first.starts_with('-') || Path::new(first).exists() => run_sniff(&args),
        Some(_) => run_ask(&args),
    }
}

const BUNDLED_SKILL_MD: &str = include_str!("../skills/tapy/SKILL.md");

fn run_drivers_cmd(args: &[String]) {
    match args.first().map(String::as_str) {
        Some("search") | Some("--remote") | Some("remote") | Some("browse") => {
            let query = args.get(1).map(String::as_str);
            if let Err(err) = registry::search_remote_drivers(query) {
                eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                std::process::exit(1);
            }
            return;
        }
        Some("install") | Some("add") => {
            if let Err(err) = registry::install_registry_drivers(&args[1..]) {
                eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                std::process::exit(1);
            }
            return;
        }
        Some("remove") | Some("rm") | Some("uninstall") => {
            let Some(name) = args.get(1) else {
                eprintln!("Usage: tapy drivers remove <driver_name>");
                std::process::exit(1);
            };
            if let Err(err) = registry::remove_custom_driver(name) {
                eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                std::process::exit(1);
            }
            return;
        }
        Some("update") | Some("upgrade") => {
            if let Err(err) = registry::update_registry_drivers() {
                eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                std::process::exit(1);
            }
            return;
        }
        _ => {}
    }

    if let Some(pos) = args
        .iter()
        .position(|a| a == "--create" || a == "create" || a == "--ai")
    {
        let auto_yes = args.iter().any(|a| a == "-y" || a == "--yes");
        let desc_parts: Vec<String> = args
            .iter()
            .enumerate()
            .filter(|(idx, a)| *idx != pos && *a != "-y" && *a != "--yes")
            .map(|(_, a)| a.clone())
            .collect();
        let desc = desc_parts.join(" ");
        if let Err(err) = drivers::custom::run_ai_driver_builder(&desc, auto_yes) {
            eprintln!("\x1b[1;31merror:\x1b[0m {err}");
            std::process::exit(1);
        }
        return;
    }

    if let Some(pos) = args.iter().position(|a| a == "--init" || a == "init" || a == "new") {
        let Some(name) = args.get(pos + 1) else {
            eprintln!("Usage: tapy drivers --init <driver_name>");
            eprintln!("Example: tapy drivers --init mytool");
            std::process::exit(1);
        };
        match drivers::custom::scaffold_custom_driver(name) {
            Ok(path) => {
                println!(
                    "\x1b[1;32m✓\x1b[0m Created custom driver template: \x1b[1m{}\x1b[0m",
                    path.display()
                );
                println!(
                    "  Try it right now: \x1b[1mtapy inspect {}://demo\x1b[0m  or  \x1b[1mtapy act {}://demo status\x1b[0m",
                    name.trim().to_ascii_lowercase(),
                    name.trim().to_ascii_lowercase()
                );
            }
            Err(err) => {
                eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                std::process::exit(1);
            }
        }
        return;
    }

    let registry = DriverRegistry::default();
    let list = registry.list_drivers();
    let builtin: Vec<_> = list.iter().filter(|(_, k, _)| *k == "built-in").collect();
    let custom: Vec<_> = list.iter().filter(|(_, k, _)| *k == "custom").collect();

    println!(
        "\x1b[1;36mtapy drivers\x1b[0m \x1b[2m· {} built-in + {} custom\x1b[0m\n",
        builtin.len(),
        custom.len()
    );
    println!("\x1b[1mBuilt-in drivers ({}):\x1b[0m", builtin.len());
    let names: Vec<&str> = builtin.iter().map(|(n, _, _)| n.as_str()).collect();
    println!("  {}\n", names.join(", "));

    println!(
        "\x1b[1mCustom user drivers ({}) in {}:\x1b[0m",
        custom.len(),
        drivers::custom::custom_drivers_dir().display()
    );
    if custom.is_empty() {
        println!("  \x1b[2m(none yet — build one interactively with `tapy drivers --create` or scaffold with `tapy drivers --init <name>`)\x1b[0m");
    } else {
        for (name, _, scheme) in custom {
            println!("  \x1b[32m✓\x1b[0m {:<18} \x1b[2m({})\x1b[0m", name, scheme);
        }
    }
}

fn run_hub_cmd(args: &[String]) {
    match args.first().map(String::as_str) {
        Some("search") | Some("browse") | Some("discover") | Some("registry") => {
            let query = args.get(1).map(String::as_str);
            if let Err(err) = registry::search_remote_hubs(query) {
                eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                std::process::exit(1);
            }
        }
        Some("add") | Some("install") => {
            if args.len() < 2 {
                eprintln!("Usage: tapy hub add <hub_id | github_owner/repo | git_url> [...]");
                eprintln!("Examples: tapy hub add humanizer superpowers");
                eprintln!("          tapy hub search          # browse 28 curated agent/skill hubs");
                std::process::exit(1);
            }
            for raw in &args[1..] {
                let repo = registry::resolve_hub_shorthand(raw);
                match catalog::add_catalog_repo(&repo) {
                    Ok((path, count)) => {
                        println!(
                            "\x1b[1;32m✓\x1b[0m Synced \x1b[1m{count}\x1b[0m agent(s)/skill(s) from {repo} ({})",
                            path.display()
                        );
                    }
                    Err(err) => {
                        eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                        std::process::exit(1);
                    }
                }
            }
            println!("  Browse installed: \x1b[1mtapy hub list [query]\x1b[0m  or  \x1b[1mtapy hub match\x1b[0m");
        }
        Some("update") => match catalog::update_all_catalogs() {
            Ok(list) if list.is_empty() => {
                println!("No Git catalogs installed yet. Add one with: tapy hub add wshobson/agents");
            }
            Ok(list) => {
                for (slug, res) in list {
                    match res {
                        Ok(n) => println!("  \x1b[32m✓\x1b[0m {slug:<28} ({n} items)"),
                        Err(e) => println!("  \x1b[31m✗\x1b[0m {slug:<28} ({e})"),
                    }
                }
            }
            Err(err) => {
                eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                std::process::exit(1);
            }
        },
        Some("remove") | Some("rm") => {
            let Some(slug) = args.get(1) else {
                eprintln!("Usage: tapy hub remove <catalog_slug>");
                std::process::exit(1);
            };
            match catalog::remove_catalog_repo(slug) {
                Ok(()) => println!("Removed catalog '{slug}'."),
                Err(err) => {
                    eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                    std::process::exit(1);
                }
            }
        }
        Some("match") => {
            let dir = resolve_cwd(args.get(1).map(PathBuf::from));
            let resolved = resolve_context(&dir);
            let query = resolved.stack.join(" ");
            let items = catalog::list_all_items();
            let hits = if query.is_empty() {
                items.iter().take(15).collect()
            } else {
                catalog::search_items(&items, &query)
            };
            println!(
                "\x1b[1;36mtapy hub match\x1b[0m \x1b[2m· {} · stack: [{}]\x1b[0m\n",
                resolved.root.display(),
                if query.is_empty() { "any" } else { &query }
            );
            if hits.is_empty() {
                println!("No matching agents/skills found. Add a catalog: `tapy hub add wshobson/agents`");
            } else {
                for it in hits.into_iter().take(20) {
                    println!(
                        "  \x1b[1;36m[{:>7}]\x1b[0m \x1b[1m{:<26}\x1b[0m \x1b[2m({}) — {}\x1b[0m",
                        it.kind.as_str(),
                        it.name,
                        it.source_repo,
                        it.description
                    );
                }
                println!("\nUse any at runtime: \x1b[1mtapy --agent <name> \"...\"\x1b[0m  or  \x1b[1mtapy --skill <name> \"...\"\x1b[0m");
            }
        }
        Some("list") | None => {
            let query = if args.len() > 1 {
                args[1..].join(" ")
            } else {
                String::new()
            };
            let items = catalog::list_all_items();
            let hits = catalog::search_items(&items, &query);
            println!(
                "\x1b[1;36mtapy hub\x1b[0m \x1b[2m· {} item(s) available ({} matching)\x1b[0m\n",
                items.len(),
                hits.len()
            );
            if hits.is_empty() {
                println!("No agents/skills found. Pull a Git catalog on demand:");
                println!("  tapy hub add wshobson/agents");
                return;
            }
            for it in hits.iter().take(35) {
                let plug = it
                    .plugin
                    .as_deref()
                    .map(|p| format!("{}/{}", it.source_repo, p))
                    .unwrap_or_else(|| it.source_repo.clone());
                println!(
                    "  \x1b[1;36m[{:>7}]\x1b[0m \x1b[1m{:<26}\x1b[0m \x1b[2m[{}]\x1b[0m",
                    it.kind.as_str(),
                    it.name,
                    plug
                );
                if !it.description.is_empty() {
                    println!("            \x1b[2m{}\x1b[0m", it.description);
                }
            }
            if hits.len() > 35 {
                println!(
                    "\n  \x1b[2m... and {} more (filter with `tapy hub list <keyword>`)\x1b[0m",
                    hits.len() - 35
                );
            }
        }
        Some(other) => {
            eprintln!("Unknown hub subcommand '{other}'. Use: search | add | list | match | update | remove");
            std::process::exit(1);
        }
    }
}

fn run_remember(args: &[String]) {
    let is_global = args.iter().any(|a| a == "--global" || a == "-g");
    let filtered: Vec<String> = args
        .iter()
        .filter(|a| *a != "--global" && *a != "-g")
        .cloned()
        .collect();
    let (note_parts, dir_override) = parse_dir_flag(&filtered);
    let note = note_parts.join(" ");
    if note.trim().is_empty() {
        eprintln!("Usage: tapy remember [--global] \"<fact or preference>\" [--dir PATH]");
        std::process::exit(1);
    }
    if is_global {
        match remember_global(&note) {
            Ok(path) => println!(
                "\x1b[32m✓\x1b[0m Saved to global user profile ({})",
                path.display()
            ),
            Err(err) => {
                eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                std::process::exit(1);
            }
        }
        return;
    }
    let dir = resolve_cwd(dir_override);
    let resolved = resolve_context(&dir);
    match remember_note(&resolved.root, &note) {
        Ok(path) => {
            println!(
                "\x1b[32m✓\x1b[0m Remembered for \x1b[1m{}\x1b[0m ({})",
                resolved.root.display(),
                path.display()
            );
        }
        Err(err) => {
            eprintln!("\x1b[1;31merror:\x1b[0m {err}");
            std::process::exit(1);
        }
    }
}

fn run_memory(args: &[String]) {
    let clear = args.iter().any(|a| a == "--clear");
    let clear_global = args.iter().any(|a| a == "--clear-global");
    let (_, dir_override) = parse_dir_flag(args);
    let dir = resolve_cwd(dir_override);
    let resolved = resolve_context(&dir);

    if clear_global {
        match clear_global_profile() {
            Ok(()) => println!("Cleared global user profile (~/.tapy/profile.mem)"),
            Err(e) => {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if clear {
        match clear_project_memory(&resolved.root) {
            Ok(()) => println!("Cleared saved memory for {}", resolved.root.display()),
            Err(e) => {
                eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    let global = read_global_profile();
    let notes = read_project_notes(&resolved.root);
    let summaries = read_session_summaries(&resolved.root);
    let injected = format_memory_for_prompt(&resolved.root);
    let est_toks = estimate_tokens(&injected);

    println!(
        "\x1b[1;36mtapy memory\x1b[0m \x1b[2m· {} · ~{} tokens injected (cap ~150 · no raw chat)\x1b[0m\n",
        resolved.root.display(),
        est_toks
    );
    if global.is_empty() {
        println!("Global Profile:  (none yet — add with `tapy remember --global \"...\"` or learned automatically)");
    } else {
        println!("Global Profile ({}):", global.len());
        for g in &global {
            println!("  • {g}");
        }
    }
    println!();
    if notes.is_empty() {
        println!("Project Notes:   (none yet — add with `tapy remember \"...\"`)");
    } else {
        println!("Project Notes ({}):", notes.len());
        for n in &notes {
            println!("  • {n}");
        }
    }
    println!();
    if summaries.is_empty() {
        println!("Summaries:       (none yet — distilled 1-line summaries saved automatically)");
    } else {
        println!("Recent Summaries ({}):", summaries.len().min(5));
        for s in summaries.iter().rev().take(5).rev() {
            println!("  · {s}");
        }
    }
}

fn run_skill(args: &[String]) {
    if args.iter().any(|a| a == "--mcp-config") {
        let exe = env::current_exe()
            .ok()
            .and_then(|p| p.canonicalize().ok())
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "tapy".to_string());
        println!(
            "{{\n  \"mcpServers\": {{\n    \"tapy\": {{\n      \"command\": \"{}\",\n      \"args\": [\"mcp\"]\n    }}\n  }}\n}}",
            escape_json_str(&exe)
        );
        return;
    }

    if let Some(pos) = args.iter().position(|a| a == "--install") {
        let Some(target_dir) = args.get(pos + 1) else {
            eprintln!("Usage: tapy skill --install <skills_root_dir>");
            eprintln!("Example: tapy skill --install ~/.agents/skills");
            std::process::exit(1);
        };
        let dest_dir = PathBuf::from(target_dir).join("tapy");
        if let Err(e) = fs::create_dir_all(&dest_dir) {
            eprintln!("Failed creating {}: {e}", dest_dir.display());
            std::process::exit(1);
        }
        let dest_file = dest_dir.join("SKILL.md");
        if let Err(e) = fs::write(&dest_file, BUNDLED_SKILL_MD) {
            eprintln!("Failed writing {}: {e}", dest_file.display());
            std::process::exit(1);
        }
        println!("Installed tapy skill to {}", dest_file.display());
        return;
    }

    print!("{BUNDLED_SKILL_MD}");
}

fn run_sniff(args: &[String]) {
    let mut mode = OutputMode::Pretty;
    let mut opts = SniffOptions::default();
    let mut target_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "--json" => mode = OutputMode::Json,
            "--prompt" => mode = OutputMode::Prompt,
            "--all" => opts.show_all = true,
            "--scope" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("Missing value for --scope (expected: local | global | all)");
                    std::process::exit(1);
                };
                match ScopeFilter::parse(val) {
                    Some(sf) => opts.scope = sf,
                    None => {
                        eprintln!("Invalid --scope value '{val}' (expected: local | global | all)");
                        std::process::exit(1);
                    }
                }
                i += 1;
            }
            s if s.starts_with("--scope=") => {
                let val = &s["--scope=".len()..];
                match ScopeFilter::parse(val) {
                    Some(sf) => opts.scope = sf,
                    None => {
                        eprintln!("Invalid --scope value '{val}' (expected: local | global | all)");
                        std::process::exit(1);
                    }
                }
            }
            "--folder-only" => {
                let show_all = opts.show_all;
                opts = SniffOptions {
                    folder: true,
                    git: false,
                    ports: false,
                    hardware: false,
                    mcp: false,
                    app: false,
                    cli: false,
                    scope: ScopeFilter::Local,
                    show_all,
                };
            }
            "--no-cli" => opts.cli = false,
            "--no-ports" => opts.ports = false,
            "--no-app" => opts.app = false,
            "--no-git" => opts.git = false,
            other if !other.starts_with('-') => {
                target_dir = Some(PathBuf::from(other));
            }
            unknown => {
                eprintln!("Unknown flag: {unknown}\nRun `tapy --help` for usage.");
                std::process::exit(1);
            }
        }
        i += 1;
    }

    let root = resolve_cwd(target_dir);
    let ctx = sniff_all(&root, opts);

    match mode {
        OutputMode::Json => println!("{}", ctx.to_json()),
        OutputMode::Prompt => print!("{}", ctx.to_prompt_context()),
        OutputMode::Pretty => print_pretty(&ctx),
    }
}

fn run_radar(args: &[String]) {
    let mut dirty_only = false;
    let mut as_json = false;
    let mut dir_override: Option<PathBuf> = None;

    for arg in args {
        match arg.as_str() {
            "--dirty" => dirty_only = true,
            "--json" => as_json = true,
            other if !other.starts_with('-') => dir_override = Some(PathBuf::from(other)),
            unknown => {
                eprintln!("Unknown flag for radar: {unknown}");
                std::process::exit(1);
            }
        }
    }

    let root = resolve_cwd(dir_override);
    let scan = scan_workspace(&root, false);
    if as_json {
        println!("{}", format_radar_json(&scan));
    } else {
        print!("{}", format_radar_text(&scan, dirty_only));
    }
}

fn run_find(args: &[String]) {
    let mut force_fresh = false;
    let mut filtered_args = Vec::new();
    for a in args {
        if a == "--fresh" {
            force_fresh = true;
        } else {
            filtered_args.push(a.clone());
        }
    }

    let (query_parts, dir_override) = parse_dir_flag(&filtered_args);
    let query = query_parts.join(" ");
    if query.trim().is_empty() {
        eprintln!("Usage: tapy find <query> [--dir WORKSPACE_PATH] [--fresh]");
        std::process::exit(1);
    }

    let root = resolve_cwd(dir_override);
    let (scan, from_cache) = scan_workspace_cached(&root, force_fresh);
    let hits = search_workspace(&scan, &query);
    if from_cache {
        eprintln!("\x1b[2m(cached workspace index · pass --fresh to rescan)\x1b[0m");
    }
    print!("{}", format_search_text(&scan, &query, &hits));
}

fn run_bloat(args: &[String]) {
    let mut top_n = 20usize;
    let mut dir_override: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--top" => {
                i += 1;
                if let Some(n) = args.get(i).and_then(|s| s.parse::<usize>().ok()) {
                    top_n = n.max(1);
                }
            }
            "--dir" => {
                i += 1;
                if let Some(d) = args.get(i) {
                    dir_override = Some(PathBuf::from(d));
                }
            }
            other if !other.starts_with('-') => dir_override = Some(PathBuf::from(other)),
            unknown => {
                eprintln!("Unknown flag for bloat: {unknown}");
                std::process::exit(1);
            }
        }
        i += 1;
    }

    let root = resolve_cwd(dir_override);
    let scan = scan_workspace(&root, true);
    print!("{}", format_bloat_text(&scan, top_n));
}

fn run_clean(args: &[String]) {
    let mut policy = SafetyPolicy::default();
    let mut positional = Vec::new();
    let mut dir_override: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--allow-destructive" => {
                policy.auto_approve_mutate = true;
                policy.allow_destructive = true;
            }
            "--non-interactive" => policy.non_interactive = true,
            "--dir" => {
                i += 1;
                if let Some(d) = args.get(i) {
                    dir_override = Some(PathBuf::from(d));
                }
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    let Some(rel_cache) = positional.first() else {
        eprintln!("Usage: tapy clean <rel_cache_path> [--dir WORKSPACE_PATH]");
        eprintln!("Example: tapy clean devbox/node_modules --dir /Users/umairbaig/WSpace");
        std::process::exit(1);
    };

    let root = resolve_cwd(dir_override);
    let req = ActionRequest {
        uri: format!("workspace://{}", root.display()),
        action: "clean".to_string(),
        payload: rel_cache.clone(),
    };
    let registry = DriverRegistry::default();
    match registry.execute(&req, policy) {
        Ok(res) => {
            println!("{}", res.output);
            if !res.ok {
                std::process::exit(1);
            }
        }
        Err(err) => {
            eprintln!("\x1b[1;31merror:\x1b[0m {err}");
            std::process::exit(1);
        }
    }
}

fn run_inspect(args: &[String]) {
    if args.is_empty() {
        eprintln!("Usage: tapy inspect <uri-or-name> [--dir PATH]");
        std::process::exit(1);
    }

    let (target_query, dir_override) = parse_dir_flag(args);
    let query = target_query.join(" ");
    let root = resolve_cwd(dir_override);
    let ctx = sniff_all(&root, SniffOptions::default());
    let uri = ctx.resolve_uri(&query);

    let registry = DriverRegistry::default();
    match registry.introspect(&uri) {
        Ok(info) => {
            println!(
                "\x1b[1;36mtapy inspect\x1b[0m \x1b[2m· driver={} · {}\x1b[0m\n",
                info.driver, info.uri
            );
            println!("\x1b[1m{}\x1b[0m", info.summary);
            if !info.capabilities.is_empty() {
                println!("\n\x1b[1mCapabilities:\x1b[0m");
                for cap in &info.capabilities {
                    println!("  • {cap}");
                }
            }
            if !info.details.is_empty() {
                println!("\n\x1b[1mDetails:\x1b[0m\n{}", info.details);
            }
        }
        Err(err) => {
            eprintln!("\x1b[1;31merror:\x1b[0m {err}");
            std::process::exit(1);
        }
    }
}

fn run_act(args: &[String]) {
    let mut policy = SafetyPolicy::default();
    let mut positional = Vec::new();
    let mut dir_override: Option<PathBuf> = None;
    let mut dry_run = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--yes" | "-y" => policy.auto_approve_mutate = true,
            "--allow-destructive" => {
                policy.auto_approve_mutate = true;
                policy.allow_destructive = true;
            }
            "--non-interactive" => policy.non_interactive = true,
            "--dry-run" => dry_run = true,
            "--dir" => {
                i += 1;
                if let Some(d) = args.get(i) {
                    dir_override = Some(PathBuf::from(d));
                }
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    if positional.len() < 2 {
        eprintln!(
            "Usage: tapy act <uri-or-name> <action> [payload...] [--dry-run] [--yes] [--non-interactive]"
        );
        std::process::exit(1);
    }

    let root = resolve_cwd(dir_override);
    let ctx = sniff_all(&root, SniffOptions::default());
    let uri = ctx.resolve_uri(&positional[0]);
    let action = positional[1].clone();
    let payload = if positional.len() > 2 {
        positional[2..].join(" ")
    } else {
        String::new()
    };

    let registry = DriverRegistry::default();
    let req = ActionRequest {
        uri,
        action,
        payload,
    };

    if dry_run {
        match registry.preview(&req, policy, Some(&root)) {
            Ok(prev) => {
                println!("{}", prev.format_text());
                if !prev.policy_allowed {
                    std::process::exit(1);
                }
            }
            Err(err) => {
                eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                std::process::exit(1);
            }
        }
        return;
    }

    match registry.execute_in(&req, policy, Some(&root)) {
        Ok(res) => {
            eprintln!("\x1b[2m[tier:{} ok:{}]\x1b[0m", res.tier, res.ok);
            println!("{}", res.output);
            if !res.ok {
                std::process::exit(1);
            }
        }
        Err(err) => {
            eprintln!("\x1b[1;31merror:\x1b[0m {err}");
            std::process::exit(1);
        }
    }
}

fn run_ask(args: &[String]) {
    let mut policy = SafetyPolicy {
        auto_approve_mutate: load_config().auto_approve_mutate,
        ..SafetyPolicy::default()
    };
    let mut prompt_parts = Vec::new();
    let mut dir_override: Option<PathBuf> = None;
    let mut persona_spec: Option<(String, Option<catalog::CatalogKind>)> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--yes" | "-y" => policy.auto_approve_mutate = true,
            "--non-interactive" => policy.non_interactive = true,
            "--agent" => {
                i += 1;
                if let Some(name) = args.get(i) {
                    persona_spec = Some((name.clone(), Some(catalog::CatalogKind::Agent)));
                }
            }
            "--skill" => {
                i += 1;
                if let Some(name) = args.get(i) {
                    persona_spec = Some((name.clone(), Some(catalog::CatalogKind::Skill)));
                }
            }
            "--dir" => {
                i += 1;
                if let Some(d) = args.get(i) {
                    dir_override = Some(PathBuf::from(d));
                }
            }
            other => prompt_parts.push(other.to_string()),
        }
        i += 1;
    }

    let prompt = prompt_parts.join(" ");
    if prompt.trim().is_empty() {
        eprintln!("Usage: tapy [--agent NAME | --skill NAME] \"<your question>\" [--dir PATH] [-y]");
        std::process::exit(1);
    }

    let extra_persona = if let Some((name, kind)) = persona_spec {
        match catalog::resolve_item(&name, kind).and_then(|it| {
            let text = catalog::load_item_prompt(&it)?;
            Ok((it, text))
        }) {
            Ok((it, text)) => {
                eprintln!(
                    "\x1b[2m  ↳ [hub]  loaded {} '{}' ({})\x1b[0m",
                    it.kind.as_str(),
                    it.name,
                    it.source_repo
                );
                Some(text)
            }
            Err(err) => {
                eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let backend = match LlmBackend::discover_or_authorize(
        policy.non_interactive,
        policy.auto_approve_mutate,
    ) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("\x1b[1;33m{err}\x1b[0m");
            std::process::exit(1);
        }
    };

    let root = resolve_cwd(dir_override);
    let ctx = sniff_all(&root, SniffOptions::default());
    eprintln!(
        "\x1b[2mtapy · {} ({}) · sniffed {} target(s) in {:.1}ms\x1b[0m",
        backend.label,
        backend.model,
        ctx.targets.len(),
        ctx.total_elapsed.as_secs_f64() * 1000.0
    );

    let registry = DriverRegistry::default();
    let mut history = Vec::new();
    match agent::run_turn(
        &backend,
        &ctx,
        &registry,
        policy,
        &mut history,
        &prompt,
        extra_persona.as_deref(),
    ) {
        Ok(answer) => println!("{answer}"),
        Err(err) => {
            eprintln!("\x1b[1;31merror:\x1b[0m {err}");
            std::process::exit(1);
        }
    }
}

fn run_watch_cmd(args: &[String]) {
    let mut policy = SafetyPolicy {
        auto_approve_mutate: load_config().auto_approve_mutate,
        ..SafetyPolicy::default()
    };
    let mut opts = watch::WatchOptions::default();
    let mut dir_override: Option<PathBuf> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--every" | "-e" | "--interval" => {
                i += 1;
                if let Some(spec) = args.get(i) {
                    match watch::parse_interval(spec) {
                        Ok(d) => opts.interval = d,
                        Err(e) => {
                            eprintln!("\x1b[1;31merror:\x1b[0m {e}");
                            std::process::exit(1);
                        }
                    }
                }
            }
            "--on" | "--rule" => {
                i += 1;
                if let Some(r) = args.get(i) {
                    opts.rule_prompt = Some(r.clone());
                }
            }
            "--max" | "--count" => {
                i += 1;
                if let Some(n) = args.get(i).and_then(|s| s.parse::<usize>().ok()) {
                    opts.max_checks = Some(n.max(1));
                }
            }
            "--always" => opts.eval_always = true,
            "--initial" => opts.eval_initial = true,
            "--yes" | "-y" => policy.auto_approve_mutate = true,
            "--non-interactive" => policy.non_interactive = true,
            "--dir" => {
                i += 1;
                if let Some(d) = args.get(i) {
                    dir_override = Some(PathBuf::from(d));
                }
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    if positional.is_empty() {
        eprintln!(
            "Usage: tapy watch <uri|name> [action] [payload...] [--every 10s] [--on \"<rule>\"] [--always] [--initial] [--max N] [-y]"
        );
        eprintln!(
            "Example: tapy watch http://127.0.0.1:8000/health --every 15s --on \"notify me if status is not ok\" -y"
        );
        std::process::exit(1);
    }

    opts.target_query = positional[0].clone();
    if positional.len() >= 2 {
        opts.action = Some(positional[1].clone());
    }
    if positional.len() >= 3 {
        opts.payload = positional[2..].join(" ");
    }

    let root = resolve_cwd(dir_override);
    if let Err(err) = watch::run_watch(&root, policy, opts) {
        eprintln!("\x1b[1;31merror:\x1b[0m {err}");
        std::process::exit(1);
    }
}

fn run_see_cmd(args: &[String]) {
    let mut policy = SafetyPolicy {
        auto_approve_mutate: load_config().auto_approve_mutate,
        ..SafetyPolicy::default()
    };
    let mut dir_override: Option<PathBuf> = None;
    let mut image_override: Option<PathBuf> = None;
    let mut parts: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--image" | "-i" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    image_override = Some(PathBuf::from(p));
                }
            }
            "--dir" => {
                i += 1;
                if let Some(d) = args.get(i) {
                    dir_override = Some(PathBuf::from(d));
                }
            }
            "--yes" | "-y" => policy.auto_approve_mutate = true,
            "--non-interactive" => policy.non_interactive = true,
            other => parts.push(other.to_string()),
        }
        i += 1;
    }

    let prompt = if parts.is_empty() {
        "Describe what is currently on my screen and highlight any errors, important status, or actionable next steps."
            .to_string()
    } else {
        parts.join(" ")
    };

    let root = resolve_cwd(dir_override);
    if let Err(err) = vision::run_see(&root, policy, &prompt, image_override) {
        eprintln!("\x1b[1;31merror:\x1b[0m {err}");
        std::process::exit(1);
    }
}

fn run_update_cmd(args: &[String]) {
    let check_only = args.iter().any(|a| a == "--check" || a == "-c");
    if let Err(err) = update::run_update(check_only) {
        eprintln!("\x1b[1;31merror:\x1b[0m {err}");
        std::process::exit(1);
    }
}

fn run_dock_cmd(args: &[String]) {
    let mut opts = dock::DockOptions::default();
    let mut dir_override: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--web" => opts.web_only = true,
            "--foreground" | "-f" => opts.foreground = true,
            "--background" | "--daemon" | "-b" | "--start-hidden" | "--hidden" => {
                opts.start_hidden = true;
            }
            "--detached" => opts.detached = true,
            "--no-menubar" => opts.no_menubar = true,
            "--stop" => opts.stop = true,
            "--autostart" | "--install-autostart" => opts.install_autostart = true,
            "--no-autostart" | "--uninstall-autostart" => opts.uninstall_autostart = true,
            "--hotkey" => {
                i += 1;
                if let Some(hk) = args.get(i) {
                    opts.hotkey = Some(hk.clone());
                }
            }
            "--port" => {
                i += 1;
                if let Some(p) = args.get(i).and_then(|s| s.parse::<u16>().ok()) {
                    opts.port = Some(p);
                }
            }
            "--dir" => {
                i += 1;
                if let Some(d) = args.get(i) {
                    dir_override = Some(PathBuf::from(d));
                }
            }
            other if !other.starts_with('-') => dir_override = Some(PathBuf::from(other)),
            unknown => {
                eprintln!("Unknown flag for dock: {unknown}");
                std::process::exit(1);
            }
        }
        i += 1;
    }

    let root = resolve_cwd(dir_override);
    if let Err(err) = dock::run_dock(&root, opts) {
        eprintln!("\x1b[1;31merror:\x1b[0m {err}");
        std::process::exit(1);
    }
}

fn run_listen_cmd(args: &[String]) {
    let mut policy = SafetyPolicy {
        auto_approve_mutate: load_config().auto_approve_mutate,
        ..SafetyPolicy::default()
    };
    let mut opts = voice::ListenOptions::default();
    let mut dir_override: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--once" | "-1" => opts.once = true,
            "--ptt" | "--push-to-talk" => opts.push_to_talk = true,
            "--no-speak" | "--quiet" | "-q" => opts.speak = false,
            "--yes" | "-y" => policy.auto_approve_mutate = true,
            "--voice" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    opts.voice = Some(v.clone());
                }
            }
            "--silence" => {
                i += 1;
                if let Some(s) = args.get(i).and_then(|s| s.parse::<f64>().ok()) {
                    opts.silence_secs = s.clamp(0.6, 5.0);
                }
            }
            "--dir" => {
                i += 1;
                if let Some(d) = args.get(i) {
                    dir_override = Some(PathBuf::from(d));
                }
            }
            other if !other.starts_with('-') => dir_override = Some(PathBuf::from(other)),
            unknown => {
                eprintln!("Unknown flag for listen: {unknown}");
                std::process::exit(1);
            }
        }
        i += 1;
    }

    let root = resolve_cwd(dir_override);
    if let Err(err) = voice::run_listen(&root, policy, opts) {
        eprintln!("\x1b[1;31merror:\x1b[0m {err}");
        std::process::exit(1);
    }
}

fn run_speak_cmd(args: &[String]) {
    let mut voice_name = None;
    let mut parts = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--voice" {
            i += 1;
            voice_name = args.get(i).cloned();
        } else {
            parts.push(args[i].clone());
        }
        i += 1;
    }
    let text = parts.join(" ");
    if text.trim().is_empty() {
        eprintln!("Usage: tapy speak \"<text>\" [--voice NAME]");
        std::process::exit(1);
    }
    if let Err(err) = voice::speak_text(&text, voice_name.as_deref()) {
        eprintln!("\x1b[1;31merror:\x1b[0m {err}");
        std::process::exit(1);
    }
}

fn run_chat(args: &[String]) {
    let mut policy = SafetyPolicy {
        auto_approve_mutate: load_config().auto_approve_mutate,
        ..SafetyPolicy::default()
    };
    let mut dir_override: Option<PathBuf> = None;
    let mut persona_spec: Option<(String, Option<catalog::CatalogKind>)> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--yes" | "-y" => policy.auto_approve_mutate = true,
            "--agent" => {
                i += 1;
                if let Some(name) = args.get(i) {
                    persona_spec = Some((name.clone(), Some(catalog::CatalogKind::Agent)));
                }
            }
            "--skill" => {
                i += 1;
                if let Some(name) = args.get(i) {
                    persona_spec = Some((name.clone(), Some(catalog::CatalogKind::Skill)));
                }
            }
            "--dir" => {
                i += 1;
                if let Some(d) = args.get(i) {
                    dir_override = Some(PathBuf::from(d));
                }
            }
            other if !other.starts_with('-') => dir_override = Some(PathBuf::from(other)),
            _ => {}
        }
        i += 1;
    }

    let extra_persona = if let Some((name, kind)) = persona_spec {
        match catalog::resolve_item(&name, kind).and_then(|it| catalog::load_item_prompt(&it)) {
            Ok(text) => Some(text),
            Err(err) => {
                eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let root = resolve_cwd(dir_override);
    if let Err(err) = agent::run_chat_repl(&root, policy, extra_persona.as_deref()) {
        eprintln!("\x1b[1;31merror:\x1b[0m {err}");
        std::process::exit(1);
    }
}

fn parse_dir_flag(args: &[String]) -> (Vec<String>, Option<PathBuf>) {
    let mut rest = Vec::new();
    let mut dir_override = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--dir" {
            i += 1;
            if let Some(d) = args.get(i) {
                dir_override = Some(PathBuf::from(d));
            }
        } else {
            rest.push(args[i].clone());
        }
        i += 1;
    }
    (rest, dir_override)
}

fn resolve_cwd(override_dir: Option<PathBuf>) -> PathBuf {
    let root = override_dir
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    root.canonicalize().unwrap_or(root)
}

fn print_pretty(ctx: &ContextMap) {
    let scope_header = match &ctx.scope {
        ContextScope::Workspace { child_projects } => {
            format!("workspace ({child_projects} projects) · {}", ctx.root)
        }
        ContextScope::Project { name } => match &ctx.invoked_subdir {
            Some(sub) => format!("project {name} (root from {sub})"),
            None => format!("project {name} · {}", ctx.root),
        },
        ContextScope::Standalone => ctx.root.clone(),
    };

    println!(
        "\x1b[1;36mtapy\x1b[0m \x1b[1m{}\x1b[0m \x1b[2m· {:.1}ms\x1b[0m",
        scope_header,
        ctx.total_elapsed.as_secs_f64() * 1000.0
    );

    if !ctx.stack.is_empty() {
        println!("\x1b[2m     ↳ stack: {}\x1b[0m", ctx.stack.join(" · "));
    }
    if !ctx.scripts.is_empty() {
        println!("\x1b[2m     ↳ scripts: {}\x1b[0m", ctx.scripts.join(" · "));
    }

    let timing: Vec<String> = ctx
        .reports
        .iter()
        .map(|r| {
            format!(
                "{}:{} ({:.1}ms)",
                r.name,
                r.found,
                r.elapsed.as_secs_f64() * 1000.0
            )
        })
        .collect();
    println!("\x1b[2m     ↳ sniffers: {}\x1b[0m\n", timing.join(" · "));

    if ctx.targets.is_empty() {
        println!("No relevant targets detected here yet.");
        return;
    }

    let print_target = |target: &model::Target| {
        let color = match target.kind {
            TargetKind::Workspace => "\x1b[1;96m",
            TargetKind::Git => "\x1b[1;93m",
            TargetKind::Database => "\x1b[1;35m",
            TargetKind::Api => "\x1b[1;32m",
            TargetKind::Hardware => "\x1b[1;33m",
            TargetKind::Project => "\x1b[1;34m",
            TargetKind::App => "\x1b[1;95m",
            TargetKind::Mcp => "\x1b[1;92m",
            TargetKind::Container => "\x1b[1;36m",
            TargetKind::Browser => "\x1b[1;96m",
            TargetKind::Data => "\x1b[1;37m",
            TargetKind::Cli => "\x1b[2m",
        };

        println!(
            "  {color}[{:>3}]\x1b[0m \x1b[1m{}\x1b[0m",
            target.kind.icon(),
            target.name
        );
        println!("        \x1b[2m{} — {}\x1b[0m", target.uri, target.summary);
    };

    let local_targets: Vec<&model::Target> = ctx
        .targets
        .iter()
        .filter(|t| t.scope == TargetScope::Local && t.kind != TargetKind::Cli)
        .collect();
    let global_targets: Vec<&model::Target> = ctx
        .targets
        .iter()
        .filter(|t| t.scope == TargetScope::Global && t.kind != TargetKind::Cli)
        .collect();
    let cli_names: Vec<&str> = ctx
        .targets
        .iter()
        .filter(|t| t.kind == TargetKind::Cli)
        .map(|t| t.name.as_str())
        .collect();

    if !local_targets.is_empty() {
        println!("  \x1b[1;36m[LOCAL]\x1b[0m");
        for target in &local_targets {
            print_target(target);
        }
    }

    if !global_targets.is_empty() || !cli_names.is_empty() {
        if !local_targets.is_empty() {
            println!();
        }
        println!("  \x1b[2;1m[GLOBAL]\x1b[0m");
        for target in &global_targets {
            print_target(target);
        }
        if !cli_names.is_empty() {
            println!("  \x1b[2m[CLI] {}\x1b[0m", cli_names.join(", "));
        }
    }

    if ctx.hidden_count > 0 {
        println!(
            "  \x1b[2m      ({} unrelated target(s) hidden · pass --all to view everything)\x1b[0m",
            ctx.hidden_count
        );
    } else if matches!(ctx.scope, ContextScope::Workspace { .. }) {
        println!(
            "\n  \x1b[2mNext: tapy radar --dirty · tapy find <query> · tapy bloat · tapy --all\x1b[0m"
        );
    }
}

fn print_help() {
    println!(
        "\x1b[1;36mtapy\x1b[0m — universal sidecar agent (tap into anything and talk to it)

USAGE:
  tapy [PATH] [FLAGS]                  Auto-sniff context-relevant targets (walks up to project root)
  tapy setup [--reset | --status]      Zero-config interactive multi-brain setup & environment check
  tapy mcp [install|uninstall|status]  Run stdio MCP server (12 tools + 3 resources) or 1-cmd install into agents
  tapy skill [--mcp-config|--install DIR] Print universal SKILL.md, MCP config JSON, or install skill
  tapy hub search [query]              Browse 28 curated GitHub agent & skill hubs (humanizer, superpowers, anthropic-skills…)
  tapy hub add <id|owner/repo> [...]   Shallow-clone curated hub by short ID or GitHub repo (e.g. `tapy hub add humanizer`)
  tapy hub list [query] | match | update Browse, stack-match, or update installed runtime agents & skills
  tapy [--agent NAME|--skill NAME] \"..\" Run any command with a runtime specialist agent or skill persona
  tapy remember \"<note>\" [--dir DIR]   Save a persistent memory note scoped to this project
  tapy memory [--dir DIR] [--clear]    View or clear saved per-project memory & recent turns
  tapy radar [DIR] [--dirty] [--json]  Parallel multi-repo Git & stack radar across a workspace
  tapy find <query> [--dir DIR] [--fresh] Fast cached cross-project search across a workspace
  tapy bloat [DIR] [--top N]           Rank reclaimable node_modules/target/.venv disk usage
  tapy clean <rel_cache> [--dir DIR]   Safely remove an allowlisted cache dir (requires CONFIRM)
  tapy inspect <uri|name> [--dir DIR]  Lazily bind a target driver & introspect capabilities
  tapy act <uri|name> <action> [body]  Execute (or --dry-run preview) an action through the 3-tier safety gate
  tapy discover [--json|--explain] [--dir DIR]   Discover declared tasks, native HTTP, CI previews & build conventions ($0 tokens)
  tapy import <task|file> [name] [--dry-run|--no-ai|--refresh] Compile any task/config into a fingerprinted .tapy/workflows/*.toml
  tapy run [<name|task>|--list|--init NAME|--create \"<desc>\"] [--dry-run|--rollback-on-fail|--diagnose] Run workflows & tasks
  tapy drivers [search|install|remove|update|--create|--init] Manage built-in + Git-verified TOML drivers
  tapy demo [list|inspect <name>|<name> [-y]]                 Run or inspect SHA-256 verified live demos & recipes
  tapy \"<natural language>\"            One-shot agent: auto-sniff, lazily bind, and answer
  tapy chat [DIR]                      Interactive multi-turn sidecar REPL
  tapy watch <target> [act] [--every 10s] [--on \"rule\"] Continuous reactive watch ($0 idle tokens)
  tapy tap [on|off [target] | --live | <uri> | -- <cmd>] Universal wiretap & safety firewall (MCP, agents, HTTP, Redis, CLI, TCP)
  tapy audit [--blocked|--mutations|--verify|--live]     Tamper-evident SHA-256 hash-chained action ledger
  tapy undo [id|file] [--list|--diff|-p|--pick N|--lines N|--checkpoint|--gc|--dir DIR|-y] Native rollback (human & AI line undo)
  tapy checkpoint [\"msg\"] [--dir DIR]                    Save an instant per-project Shadow Git checkpoint (real .git untouched)
  tapy shadow [status|on|off|log|diff|restore] [--dir DIR] Inspect or manage automatic per-project Shadow Git timeline
  tapy see [question] [--image PATH]   Screen vision: capture desktop or inspect image with AI
  tapy dock [--hotkey cmd-shift-t|opt-space] [--autostart|--stop|--foreground|--web] macOS Menu Bar + Floating Sidecar
  tapy listen [--ptt|--once|--quiet|-y] Voice / Push-to-Talk mode (native macOS Speech + TTS)
  tapy speak \"<text>\" [--voice NAME]   Speak text aloud via macOS TTS
  tapy update [--check]                Self-update tapy from GitHub Releases (SHA-256 verified)

SNIFF FLAGS:
  --all                                Show all targets (disable context-relevance filtering)
  --scope local|global|all             Restrict output to folder-local, machine-global, or both (default: all)
  --folder-only                        Only scan the target folder
  --no-cli / --no-ports / --no-app / --no-git
  --prompt                             Print the compact LLM Context Map
  --json                               Output structured JSON

SAFETY FLAGS (for `act`, `ask`, `chat`, `clean`):
  -y, --yes                            Auto-approve MUTATE actions
  --non-interactive                    Block MUTATE/DESTRUCTIVE actions instead of prompting"
    );
}

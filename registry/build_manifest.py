#!/usr/bin/env python3
"""Regenerates registry/manifest.json with exact SHA-256 digests for all demos and TOML drivers."""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent

DEMOS = [
    {
        "id": "firewall",
        "title": "Prompt-Injection Firewall",
        "category": "engineering",
        "summary": "Blocks DROP TABLE in compiled Rust SafetyTier + verifies SHA-256 audit chain",
        "path": "demos/firewall.sh",
        "runner": "sh",
        "requires": ["sqlite3"],
        "real_world": "Guard AI coding agents against destructive SQL/shell prompt injections",
        "recipe": "https://github.com/UmairBaig8/tapy/blob/main/docs/recipes/README.md#1-prompt-injection-firewall-tapy-demo-firewall",
    },
    {
        "id": "line-undo",
        "title": "Human & AI Line-by-Line Undo",
        "category": "engineering",
        "summary": "Zero-setup Shadow Git checkpoint, numbered line diff & undo with real .git untouched",
        "path": "demos/line-undo.sh",
        "runner": "sh",
        "requires": ["git"],
        "real_world": "Revert broken AI edits by line number without polluting your git history",
        "recipe": "https://github.com/UmairBaig8/tapy/blob/main/docs/recipes/README.md#2-human--ai-line-by-line-undo-tapy-demo-line-undo",
    },
    {
        "id": "sqlite-cow",
        "title": "0-Byte SQLite Time Machine",
        "category": "engineering",
        "summary": "APFS/reflink CoW auto-snapshot before SQLite mutation + instant rollback via tapy undo",
        "path": "demos/sqlite-cow.sh",
        "runner": "sh",
        "requires": ["sqlite3"],
        "real_world": "Make every local dev/AI database mutation 1-command reversible in <10ms",
        "recipe": "https://github.com/UmairBaig8/tapy/blob/main/docs/recipes/README.md#3-0-byte-sqlite-time-machine-tapy-demo-sqlite-cow",
    },
    {
        "id": "web-qa",
        "title": "Full-Stack Web QA (Zero Playwright)",
        "category": "engineering",
        "summary": "Drives live Chrome form via cdp:// and asserts backend SQLite row in one pipeline",
        "path": "demos/web-qa.sh",
        "runner": "sh",
        "requires": ["python3", "chrome"],
        "real_world": "Replace heavy Playwright/Selenium CI smoke tests with a 15-line script",
        "recipe": "https://github.com/UmairBaig8/tapy/blob/main/docs/recipes/README.md#4-full-stack-web-qa-without-playwright-tapy-demo-web-qa",
    },
    {
        "id": "mcp-benchmark",
        "title": "MCP Bloat Benchmark",
        "category": "engineering",
        "summary": "Measures live tapy mcp cold-start latency (~7ms) & schema token cost (~850 tokens)",
        "path": "demos/mcp-benchmark.sh",
        "runner": "sh",
        "requires": ["python3"],
        "real_world": "Replace 10 separate Node/Python MCP servers with 1 pure-Rust tapy binary",
        "recipe": "https://github.com/UmairBaig8/tapy/blob/main/docs/recipes/README.md#5-mcp-bloat-benchmark-tapy-demo-mcp-benchmark",
    },
    {
        "id": "dino",
        "title": "Chrome Dino 60 FPS Autopilot",
        "category": "games",
        "summary": "Drives chromedino.com live at 60 Hz with speed-adaptive jumping & ducking",
        "path": "demos/dino.py",
        "runner": "python3",
        "requires": ["python3", "chrome"],
        "real_world": "Continuous 60 Hz monitoring & actuation of canvas/WebGL browser apps",
        "recipe": "https://github.com/UmairBaig8/tapy/blob/main/docs/recipes/README.md#6-chrome-dino-60-fps-autopilot-tapy-demo-dino",
    },
    {
        "id": "2048",
        "title": "2048 Live Expectimax AI",
        "category": "games",
        "summary": "Reads live .tile-position-X-Y DOM on 2048game.com & plays Expectimax strategy",
        "path": "demos/2048.py",
        "runner": "python3",
        "requires": ["python3", "chrome"],
        "real_world": "Parse structured state from DOM classes & automate multi-step web grids",
        "recipe": "https://github.com/UmairBaig8/tapy/blob/main/docs/recipes/README.md#7-2048-expectimax-ai-tapy-demo-2048",
    },
    {
        "id": "minesweeper",
        "title": "Expert Minesweeper CSP Solver",
        "category": "games",
        "summary": "Solves live 16x30 minesweeperonline.com with CSP subset deduction & left/right clicks",
        "path": "demos/minesweeper.py",
        "runner": "python3",
        "requires": ["python3", "chrome"],
        "real_world": "Automate dense legacy web admin portals, tables & context menus",
        "recipe": "https://github.com/UmairBaig8/tapy/blob/main/docs/recipes/README.md#8-expert-minesweeper-1630-csp-solver-tapy-demo-minesweeper",
    },
    {
        "id": "wordle",
        "title": "Wordle Shannon Entropy Solver",
        "category": "games",
        "summary": "Solves live wordlegame.org puzzles using Shannon entropy + real tile-color polling",
        "path": "demos/wordle.py",
        "runner": "python3",
        "requires": ["python3", "chrome"],
        "real_world": "Reliable async React/SPA form testing that polls real CSS feedback",
        "recipe": "https://github.com/UmairBaig8/tapy/blob/main/docs/recipes/README.md#9-wordle-shannon-entropy-solver-tapy-demo-wordle",
    },
    {
        "id": "flappy",
        "title": "Flappy Bird 60 Hz Reflex AI",
        "category": "games",
        "summary": "Tracks #player & .pipe hitboxes live on nebezb.com/floppybird with target laser",
        "path": "demos/flappy.py",
        "runner": "python3",
        "requires": ["python3", "chrome"],
        "real_world": "Visual layout geometry assertions & live interactive browser overlays",
        "recipe": "https://github.com/UmairBaig8/tapy/blob/main/docs/recipes/README.md#10-flappy-bird-60-hz-reflex-ai-tapy-demo-flappy",
    },
]

DRIVERS = [
    {"id": "stripe", "scheme": "stripe://", "category": "payments", "summary": "Stripe CLI driver for customers, charges, webhooks & refunds", "path": "drivers/stripe.toml", "requires": ["stripe"]},
    {"id": "linear", "scheme": "linear://", "category": "issues", "summary": "Linear GraphQL API driver for teams, issues & comments", "path": "drivers/linear.toml", "requires": ["curl", "$LINEAR_API_KEY"]},
    {"id": "jira", "scheme": "jira://", "category": "issues", "summary": "Jira REST API driver for reading, JQL search & comments", "path": "drivers/jira.toml", "requires": ["curl", "$JIRA_BASE_URL", "$JIRA_AUTH"]},
    {"id": "slack", "scheme": "slack://", "category": "comms", "summary": "Slack Web API driver for channels, history & posting", "path": "drivers/slack.toml", "requires": ["curl", "$SLACK_BOT_TOKEN"]},
    {"id": "cloudflare", "scheme": "cf://", "category": "cloud", "summary": "Cloudflare Wrangler driver for Workers, KV, D1 & deploys", "path": "drivers/cloudflare.toml", "requires": ["wrangler"]},
    {"id": "supabase", "scheme": "supabase://", "category": "data", "summary": "Supabase CLI driver for status, DB diffs, migrations & functions", "path": "drivers/supabase.toml", "requires": ["supabase"]},
    {"id": "terraform", "scheme": "tf://", "category": "infra", "summary": "Terraform IaC driver with strict Read/Mutate/Destructive gates", "path": "drivers/terraform.toml", "requires": ["terraform"]},
    {"id": "gcp", "scheme": "gcp://", "category": "cloud", "summary": "Google Cloud (gcloud) driver for projects, VMs, Cloud Run & logs", "path": "drivers/gcp.toml", "requires": ["gcloud"]},
    {"id": "sentry", "scheme": "sentry://", "category": "observability", "summary": "Sentry REST API driver for inspecting & resolving errors", "path": "drivers/sentry.toml", "requires": ["curl", "$SENTRY_AUTH_TOKEN"]},
    {"id": "homeassistant", "scheme": "ha://", "category": "iot", "summary": "Home Assistant REST API driver for sensors & smart devices", "path": "drivers/homeassistant.toml", "requires": ["curl", "$HA_URL", "$HA_TOKEN"]},
]

HUBS = [
    {"id": "humanizer", "repo": "blader/humanizer", "category": "writing", "summary": "Remove AI writing patterns and tells from prose & social posts"},
    {"id": "superpowers", "repo": "obra/superpowers", "category": "engineering", "summary": "Agentic skills framework & disciplined software engineering workflow"},
    {"id": "anthropic-skills", "repo": "anthropics/skills", "category": "official", "summary": "Official Anthropic public Agent Skills catalog"},
    {"id": "openai-skills", "repo": "openai/skills", "category": "official", "summary": "Official OpenAI Codex curated Skills catalog"},
    {"id": "vercel-skills", "repo": "vercel-labs/agent-skills", "category": "official", "summary": "Official Vercel agent skills for Next.js, React & web performance"},
    {"id": "wshobson-agents", "repo": "wshobson/agents", "category": "engineering", "summary": "100+ specialist agents, skills, plugins & commands across stacks"},
    {"id": "mattpocock-skills", "repo": "mattpocock/skills", "category": "engineering", "summary": "Pragmatic engineering & TypeScript skills by Matt Pocock"},
    {"id": "addyosmani-skills", "repo": "addyosmani/agent-skills", "category": "engineering", "summary": "Production-grade web & software engineering skills by Addy Osmani"},
    {"id": "karpathy-skills", "repo": "multica-ai/andrej-karpathy-skills", "category": "engineering", "summary": "Coding-agent behavioral guidelines inspired by Andrej Karpathy"},
    {"id": "ecc", "repo": "affaan-m/ECC", "category": "engineering", "summary": "Agent harness skills, instincts, memory & security workflows"},
    {"id": "voltagent-subagents", "repo": "VoltAgent/awesome-claude-code-subagents", "category": "engineering", "summary": "100+ specialized engineering subagents across languages & infra"},
    {"id": "caveman", "repo": "JuliusBrussee/caveman", "category": "productivity", "summary": "Token-saving compressed output skill for coding agents"},
    {"id": "i-have-adhd", "repo": "ayghri/i-have-adhd", "category": "productivity", "summary": "Direct, answer-first output skill that stops agents burying the point"},
    {"id": "ui-ux-pro-max", "repo": "nextlevelbuilder/ui-ux-pro-max-skill", "category": "design", "summary": "UI/UX design intelligence skill across web & mobile platforms"},
    {"id": "taste-skill", "repo": "Leonxlnx/taste-skill", "category": "design", "summary": "Art direction & visual review skills to avoid generic AI pages"},
    {"id": "hallmark", "repo": "Nutlope/hallmark", "category": "design", "summary": "Anti-AI-slop web design skill for Claude Code, Cursor & Codex"},
    {"id": "emilkowalski-skills", "repo": "emilkowalski/skills", "category": "design", "summary": "UI polish, motion & design-engineering skills by Emil Kowalski"},
    {"id": "trailofbits-skills", "repo": "trailofbits/skills", "category": "security", "summary": "Trail of Bits security research, code audit & vulnerability skills"},
    {"id": "cloudflare-audit", "repo": "cloudflare/security-audit-skill", "category": "security", "summary": "Multi-phase security audit skill with verified machine-readable findings"},
    {"id": "cloudflare-skills", "repo": "cloudflare/skills", "category": "cloud", "summary": "Official Cloudflare skills for Workers, KV, D1 & edge apps"},
    {"id": "supabase-skills", "repo": "supabase/agent-skills", "category": "cloud", "summary": "Official Supabase skills for Postgres, Auth, RLS & Edge Functions"},
    {"id": "expo-skills", "repo": "expo/skills", "category": "mobile", "summary": "Official Expo & React Native skills for EAS & mobile builds"},
    {"id": "obsidian-skills", "repo": "obsidianmd/obsidian-skills", "category": "knowledge", "summary": "Official Obsidian skills for Markdown, Bases & JSON Canvas"},
    {"id": "graphify", "repo": "Graphify-Labs/graphify", "category": "architecture", "summary": "Deterministic AST knowledge-graph skill for any codebase"},
    {"id": "archify", "repo": "tt-a1i/archify", "category": "architecture", "summary": "Interactive architecture diagrams & PR walkthrough skill"},
    {"id": "marketingskills", "repo": "coreyhaines31/marketingskills", "category": "growth", "summary": "Marketing skills: copywriting, CRO, SEO, analytics & growth"},
    {"id": "last30days", "repo": "mvanhorn/last30days-skill", "category": "research", "summary": "Social & trend research skill across Reddit, X, HN & YouTube"},
    {"id": "scientific-skills", "repo": "K-Dense-AI/scientific-agent-skills", "category": "research", "summary": "177+ validated scientific skills for biology, chemistry & medicine"},
]


def sha256_file(rel_path: str) -> str:
    data = (ROOT / rel_path).read_bytes()
    return hashlib.sha256(data).hexdigest()


def scan_toml_drivers():
    """Auto-discover all registry/drivers/*.toml files and compute exact SHA-256 digests."""
    drivers = []
    for path in sorted((ROOT / "drivers").glob("*.toml")):
        text = path.read_text(encoding="utf-8")
        did = path.stem
        scheme = f"{did}://"
        category = "tools"
        summary = ""
        requires = []
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("# Category:"):
                category = s.split(":", 1)[1].strip()
            elif s.startswith("# Requires:"):
                raw_req = s.split(":", 1)[1].strip()
                requires = [r.strip() for r in raw_req.split(",") if r.strip()]
            elif s.startswith("scheme ="):
                scheme = s.split("=", 1)[1].strip().strip('"').strip("'")
            elif s.startswith("summary ="):
                summary = s.split("=", 1)[1].strip().strip('"').strip("'")
        drivers.append({
            "id": did,
            "scheme": scheme,
            "category": category,
            "summary": summary,
            "path": f"drivers/{path.name}",
            "requires": requires,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        })
    return drivers


def main():
    demos_out = [{**d, "sha256": sha256_file(d["path"])} for d in DEMOS]
    drivers_out = scan_toml_drivers()
    manifest = {"version": "1", "demos": demos_out, "drivers": drivers_out, "hubs": HUBS}
    out_path = ROOT / "manifest.json"
    out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({len(demos_out)} demos, {len(drivers_out)} drivers, {len(HUBS)} hubs)")


if __name__ == "__main__":
    main()

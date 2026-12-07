# tapy Community Registry (Live Demos & TOML Drivers)

This directory powers two zero-bloat `tapy` features — keeping the pure-Rust binary at **~1.5 MB forever** while scaling to unlimited live demos and SaaS/cloud/dev drivers:

1. **Live Demos (`tapy demo`)** — 10 SHA-256 verified scripts anyone can inspect (`tapy demo inspect <name>`) and run live on their own machine (`tapy demo <name>`).
2. **Community TOML Drivers (`tapy drivers install <name>`)** — **417** declarative `~/.tapy/drivers/*.toml` plugins verified by SHA-256 and TOML-validated before installation.
3. **Curated Agent & Skill Hubs (`tapy hub search` / `tapy hub add <id>`)** — **28** verified GitHub skill & agent repositories (Anthropic, OpenAI, Vercel, `blader/humanizer`, `obra/superpowers`, Trail of Bits, Cloudflare, Supabase, and more) installable by short ID.

## Contributing a New Driver or Demo
1. Add a 20–40 line `.toml` file under `registry/drivers/<name>.toml` (or demo script under `registry/demos/`).
2. Add its metadata to `registry/build_manifest.py` and run:
   ```bash
   python3 registry/build_manifest.py
   cargo test registry
   ```
3. Every `cargo test` run automatically checks every SHA-256 digest and parses every `.toml` driver through `tapy`'s real parser.

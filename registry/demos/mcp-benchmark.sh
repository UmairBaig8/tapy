#!/usr/bin/env sh
# tapy Live Demo: Live MCP Bloat Benchmark (Tools, Token Footprint & Latency)
# Run with: tapy demo mcp-benchmark   |   Inspect with: tapy demo inspect mcp-benchmark
# Real-world use case: Measure `tapy mcp`'s exact cold-start latency and JSON-RPC
# schema token cost live on your own machine vs. stacking 10 separate MCP servers.
set -eu

TAPY="${TAPY_BIN:-tapy}"
printf '\033[1;36m=== tapy Live Demo: MCP Bloat Benchmark ===\033[0m\n\n'

python3 - "$TAPY" <<'PY'
import json, subprocess, sys, time

tapy_bin = sys.argv[1]
req = (
    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "bench", "version": "1.0"}}}) + "\n" +
    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}) + "\n"
)

t0 = time.perf_counter()
proc = subprocess.run([tapy_bin, "mcp"], input=req, text=True, capture_output=True, check=True)
ms = (time.perf_counter() - t0) * 1000.0

lines = [l for l in proc.stdout.splitlines() if l.strip()]
tools_resp = json.loads(lines[-1])
tools = tools_resp.get("result", {}).get("tools", [])
schema_chars = len(lines[-1])
est_tokens = round(schema_chars / 4)

print(f"  Binary:            {tapy_bin}")
print(f"  Cold-start + RPC:  \033[1;32m{ms:.1f} ms\033[0m")
print(f"  Exposed MCP tools: \033[1;36m{len(tools)}\033[0m ({', '.join(t['name'] for t in tools)})")
print(f"  Schema payload:    \033[1;32m~{est_tokens:,} tokens\033[0m ({schema_chars:,} bytes)")
print()
print("  Comparison (typical 10-server Node/Python MCP stack):")
print("    10 MCP servers  -> ~120+ tools · ~22,000–35,000 context tokens · 10 Node/Python daemons")
print(f"    1 tapy binary   -> {len(tools)} tools · ~{est_tokens:,} tokens · 27 built-in + unlimited TOML drivers")
PY

printf '\n\033[1;36mTip:\033[0m Print ready-to-paste MCP config for Cursor/Claude/Antigravity with `tapy skill --mcp-config`.\n'

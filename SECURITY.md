# Security Policy

Security is a first-class architectural constraint in **tapy**. Because `tapy` bridges AI models to local systems, databases, cloud accounts, and hardware, every boundary is enforced deterministically in Rust—never delegated to prompt instructions alone.

---

## Built-In Security Guarantees

| Boundary | Enforcement Mechanism |
|---|---|
| **Universal 3-Tier Safety Gate** | Every driver action is classified in Rust as `Read` (auto), `Mutate` (`[y/N]`), or `Destructive` (explicit `CONFIRM`). |
| **Remote / MCP Blast-Radius Lock** | `Destructive` actions are **unconditionally blocked** over `tapy mcp` and the local HTTP/Dock bridge. |
| **Read-Only Database Defaults** | SQLite opens with `-readonly`; PostgreSQL read queries execute inside `default_transaction_read_only=on`. |
| **Automatic Credential Redaction** | `.env` values, PostgreSQL connection passwords, Docker secret env vars, and Git remote tokens are redacted before leaving any driver. |
| **Hardened Loopback Sidecar** | `tapy dock` binds strictly to `127.0.0.1`, requires a per-session 128-bit `/dev/urandom` `X-Tapy-Token` header, and validates `Origin` / `Sec-Fetch-Site` headers against DNS rebinding and CSRF. |
| **Verified Self-Updates** | `tapy update` verifies release tarballs against published `SHA256SUMS.txt` before replacing the binary. |
| **Zero Supply-Chain Surface** | `0` external crates in `Cargo.toml` — pure Rust `std` only. |

---

## Supported Versions

| Version | Supported |
|---|---|
| `0.2.x` | Yes |
| `< 0.2.0` | Please upgrade via `tapy update` or `brew upgrade tapy` |

---

## Reporting a Vulnerability

**Please do not report security vulnerabilities via public GitHub issues.**

Instead, please report them responsibly using one of the following methods:

1. **GitHub Private Vulnerability Reporting (Preferred):**  
   Go to the repository's **Security → Advisories → Report a vulnerability** page:  
   https://github.com/UmairBaig8/tapy/security/advisories/new
2. **Direct Contact:** If private advisories are unavailable, open a minimal issue asking for a private security contact without disclosing exploit details.

### What to Include
- Description of the vulnerability and affected driver/component (`src/...`)
- Minimal reproduction steps or proof-of-concept
- Potential impact (e.g., safety-tier bypass, credential leak, CSRF/DNS rebinding, path traversal)
- Suggested fix if you have one

### Response Timeline
- **Acknowledgement:** Within 48 hours
- **Triage & Fix:** Critical safety-gate bypasses or RCEs are prioritized immediately, with a coordinated release and credit in `CHANGELOG.md` (unless you prefer anonymity).

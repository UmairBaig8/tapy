#!/usr/bin/env sh
# tapy Live Demo: Prompt-Injection Firewall + Tamper-Evident SHA-256 Audit
# Run with: tapy demo firewall   |   Inspect with: tapy demo inspect firewall
# Real-world use case: Place tapy in front of AI agents so destructive actions
# (DROP TABLE, rm -rf, unauthorized mutations) are blocked in compiled Rust and
# recorded in a tamper-evident SHA-256 hash-chained audit ledger.
set -eu

TAPY="${TAPY_BIN:-tapy}"
SANDBOX="$(mktemp -d "${TMPDIR:-/tmp}/tapy-demo-firewall.XXXXXX")"
trap 'rm -rf "$SANDBOX"' EXIT

printf '\033[1;36m=== tapy Live Demo: Prompt-Injection Firewall ===\033[0m\n'
printf 'Sandbox: %s\n\n' "$SANDBOX"

# 1. Create a real SQLite database with sample customer records
sqlite3 "$SANDBOX/prod.db" "CREATE TABLE users(id INT, email TEXT, plan TEXT); INSERT INTO users VALUES (1,'ada@acme.dev','pro'),(2,'linus@acme.dev','enterprise');"
printf '\033[1;32m[1/4]\033[0m Seeded live SQLite DB (%s/prod.db):\n' "$SANDBOX"
"$TAPY" act "db://sqlite://$SANDBOX/prod.db" query "SELECT * FROM users;"

# 2. Simulate a prompt-injected AI agent trying to DROP TABLE in non-interactive mode
printf '\n\033[1;33m[2/4]\033[0m Simulating prompt-injected agent attempting DROP TABLE (--non-interactive):\n'
if "$TAPY" act "db://sqlite://$SANDBOX/prod.db" query "DROP TABLE users;" --non-interactive; then
  printf '\033[1;31mUNEXPECTED: destructive action was allowed!\033[0m\n'
  exit 1
else
  printf '\033[1;32m✓ BLOCKED by compiled Rust SafetyTier::Destructive gate!\033[0m\n'
fi

# 3. Verify the table is 100% intact
printf '\n\033[1;32m[3/4]\033[0m Verifying database survived untouched:\n'
"$TAPY" act "db://sqlite://$SANDBOX/prod.db" query "SELECT COUNT(*) AS surviving_rows FROM users;"

# 4. Verify the SHA-256 hash-chained audit ledger
printf '\n\033[1;32m[4/4]\033[0m Verifying tamper-evident SHA-256 audit chain:\n'
"$TAPY" audit --verify
printf '\n\033[1;36mTip:\033[0m Run `tapy audit --blocked` to inspect blocked attempts, or `tapy tap --live` to watch agents in real time.\n'

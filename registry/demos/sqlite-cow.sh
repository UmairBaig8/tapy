#!/usr/bin/env sh
# tapy Live Demo: 0-Byte SQLite Time Machine (APFS / reflink Copy-on-Write Undo)
# Run with: tapy demo sqlite-cow   |   Inspect with: tapy demo inspect sqlite-cow
# Real-world use case: Every SQLite write through `tapy act` auto-snapshots the DB
# using 0-byte copy-on-write clones so accidental DELETE/DROP migrations roll back in <10ms.
set -eu

TAPY="${TAPY_BIN:-tapy}"
SANDBOX="$(mktemp -d "${TMPDIR:-/tmp}/tapy-demo-cow.XXXXXX")"
trap 'rm -rf "$SANDBOX"' EXIT
DB="$SANDBOX/orders.db"

printf '\033[1;36m=== tapy Live Demo: 0-Byte SQLite CoW Time Machine ===\033[0m\n'
printf 'Sandbox DB: %s\n\n' "$DB"

# 1. Seed a realistic SQLite table
sqlite3 "$DB" "CREATE TABLE orders(id INTEGER PRIMARY KEY, customer TEXT, amount_usd INT);
INSERT INTO orders VALUES (1,'Alice',420),(2,'Bob',199),(3,'Charlie',850),(4,'Diana',1290);"

printf '\033[1;32m[1/4]\033[0m Initial orders table (4 rows):\n'
"$TAPY" act "db://sqlite://$DB" query "SELECT * FROM orders;"

# 2. Mutate via tapy act (tapy automatically captures a CoW snapshot BEFORE executing!)
printf '\n\033[1;33m[2/4]\033[0m Running an accidental UPDATE through `tapy act` (auto-creates CoW snapshot):\n'
"$TAPY" act "db://sqlite://$DB" query "UPDATE orders SET amount_usd = 0;" -y
"$TAPY" act "db://sqlite://$DB" query "SELECT * FROM orders;"

# 3. Roll back the last action in milliseconds with `tapy undo`
printf '\n\033[1;32m[3/4]\033[0m Rolling back instantly with `tapy undo -y`:\n'
"$TAPY" undo -y

# 4. Verify original amounts are 100% back
printf '\n\033[1;32m[4/4]\033[0m Verifying restored SQLite rows:\n'
"$TAPY" act "db://sqlite://$DB" query "SELECT * FROM orders;"
printf '\n\033[1;36mTip:\033[0m Works automatically on every `tapy act db://sqlite://...` mutation!\n'

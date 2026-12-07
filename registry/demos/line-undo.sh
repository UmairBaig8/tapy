#!/usr/bin/env sh
# tapy Live Demo: Human & AI Line-by-Line Undo (Zero-Setup Shadow Git)
# Run with: tapy demo line-undo   |   Inspect with: tapy demo inspect line-undo
# Real-world use case: Undo specific lines an AI agent broke without touching
# your real .git history, staging area, or clean edits in the same file.
set -eu

TAPY="${TAPY_BIN:-tapy}"
SANDBOX="$(mktemp -d "${TMPDIR:-/tmp}/tapy-demo-undo.XXXXXX")"
trap 'rm -rf "$SANDBOX"' EXIT

printf '\033[1;36m=== tapy Live Demo: Line-by-Line Undo (Shadow Git) ===\033[0m\n'
printf 'Sandbox: %s\n\n' "$SANDBOX"

# 1. Create a small project with a real .git repo
cd "$SANDBOX"
git init -q
cat > app.py <<'EOF'
def calculate_total(price: float, qty: int) -> float:
    tax_rate = 0.08
    subtotal = price * qty
    return round(subtotal * (1 + tax_rate), 2)
EOF
git add app.py && git -c user.name="tapy-demo" -c user.email="demo@tapy.local" commit -q -m "initial clean app"

# 2. Save a Shadow Git checkpoint (real .git stays completely untouched)
printf '\033[1;32m[1/4]\033[0m Saving instant Shadow Git baseline:\n'
"$TAPY" checkpoint "clean-baseline" --dir "$SANDBOX"

# 3. Simulate an AI edit that adds a helpful docstring AND accidentally breaks tax_rate
cat > app.py <<'EOF'
def calculate_total(price: float, qty: int) -> float:
    """Compute final order total with tax."""
    tax_rate = 9.99  # BUG introduced by AI refactor
    subtotal = price * qty
    return round(subtotal * (1 + tax_rate), 2)
EOF
printf '\n\033[1;33m[2/4]\033[0m Inspecting numbered line diff (`tapy undo app.py --diff`):\n'
"$TAPY" undo app.py --diff --dir "$SANDBOX"

# 4. Revert ONLY the buggy change while verifying real .git history is untouched
printf '\n\033[1;32m[3/4]\033[0m Restoring app.py from Shadow Git (`tapy undo app.py -y`):\n'
"$TAPY" undo app.py -y --dir "$SANDBOX"

printf '\n\033[1;32m[4/4]\033[0m File restored & real .git log completely untouched:\n'
cat app.py
printf '\nReal git commits (still 1):\n'
git log --oneline
printf '\n\033[1;36mTip:\033[0m In your own repo, run `tapy undo <file> -p` for interactive numbered line picking!\n'

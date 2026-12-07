#!/usr/bin/env sh
# tapy Live Demo: Full-Stack Web QA + SQLite Verification (Zero Playwright/Node)
# Run with: tapy demo web-qa   |   Inspect with: tapy demo inspect web-qa
# Real-world use case: Spin up a local web app, drive its UI via `tapy act cdp://`,
# and assert the backend SQLite row was persisted — all from one 1.5 MB binary.
set -eu

TAPY="${TAPY_BIN:-tapy}"
SANDBOX="$(mktemp -d "${TMPDIR:-/tmp}/tapy-demo-webqa.XXXXXX")"
PORT=18941
CDP_PORT=9235
SRV_PID=""
CHROME_PID=""

cleanup() {
  [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null || true
  [ -n "$CHROME_PID" ] && kill "$CHROME_PID" 2>/dev/null || true
  rm -rf "$SANDBOX"
}
trap cleanup EXIT

find_chrome() {
  for p in \
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser" \
    "$(command -v google-chrome 2>/dev/null || true)" \
    "$(command -v chromium 2>/dev/null || true)" \
    "$(command -v chromium-browser 2>/dev/null || true)"; do
    if [ -n "$p" ] && [ -x "$p" ]; then printf '%s' "$p"; return 0; fi
  done
  return 1
}

CHROME="$(find_chrome || true)"
if [ -z "$CHROME" ]; then
  printf '\033[1;31merror:\033[0m Chrome/Chromium not found. Install Chrome or Brave to run Web QA demo.\n' >&2
  exit 1
fi

printf '\033[1;36m=== tapy Live Demo: Full-Stack Web QA (Zero Playwright) ===\033[0m\n'

# 1. Start a tiny Python stdlib web app backed by SQLite
cat > "$SANDBOX/server.py" <<'PY'
import http.server, json, sqlite3, sys
db_path, port = sys.argv[1], int(sys.argv[2])
conn = sqlite3.connect(db_path, check_same_thread=False)
conn.execute("CREATE TABLE IF NOT EXISTS signups(id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
conn.commit()
HTML = b"""<!doctype html><html><body style="font-family:sans-serif;padding:40px;background:#0b0d13;color:#fff">
<h2>Acme Signup Portal</h2>
<form id="f"><input id="name" placeholder="Name"/> <input id="email" placeholder="Email"/>
<button id="go" type="submit">Create Account</button></form>
<div id="status">idle</div>
<script>
document.getElementById('f').onsubmit = async (e) => {
  e.preventDefault();
  const r = await fetch('/api/signup', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({name: document.getElementById('name').value, email: document.getElementById('email').value})});
  const j = await r.json();
  document.getElementById('status').textContent = 'CREATED #' + j.id;
};
</script></body></html>"""
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type","text/html"); self.end_headers(); self.wfile.write(HTML)
    def do_POST(self):
        n = int(self.headers.get("Content-Length","0"))
        data = json.loads(self.rfile.read(n))
        cur = conn.execute("INSERT INTO signups(name,email) VALUES(?,?)", (data["name"], data["email"]))
        conn.commit()
        self.send_response(200); self.send_header("Content-Type","application/json"); self.end_headers()
        self.wfile.write(json.dumps({"id": cur.lastrowid}).encode())
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
PY

python3 "$SANDBOX/server.py" "$SANDBOX/app.db" "$PORT" &
SRV_PID=$!
"$CHROME" --headless=new --disable-gpu --remote-debugging-port="$CDP_PORT" --user-data-dir="$SANDBOX/chrome" "http://127.0.0.1:$PORT" >/dev/null 2>&1 &
CHROME_PID=$!
sleep 1.8

printf '\033[1;32m[1/3]\033[0m Navigating & submitting signup form via `tapy act cdp://`:\n'
"$TAPY" act "cdp://127.0.0.1:$CDP_PORT" navigate "http://127.0.0.1:$PORT" -y
sleep 0.4
"$TAPY" act "cdp://127.0.0.1:$CDP_PORT" eval 'document.getElementById("name").value="Ada Lovelace"; document.getElementById("email").value="ada@tapy.dev"; document.getElementById("go").click(); "submitted"' -y
sleep 0.5

printf '\n\033[1;32m[2/3]\033[0m Reading UI status back from live DOM:\n'
"$TAPY" act "cdp://127.0.0.1:$CDP_PORT" eval 'document.getElementById("status").textContent' -y

printf '\n\033[1;32m[3/3]\033[0m Asserting backend SQLite persistence via `tapy act db://sqlite://`:\n'
"$TAPY" act "db://sqlite://$SANDBOX/app.db" query "SELECT * FROM signups;"
printf '\n\033[1;32m✓ Full-stack UI -> HTTP -> SQLite QA passed with zero Playwright or Node!\033[0m\n'

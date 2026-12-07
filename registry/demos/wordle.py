#!/usr/bin/env python3
"""
tapy Live Demo: Live Wordle Shannon Entropy Solver (live visible browser)
Run:     tapy demo wordle
Inspect: tapy demo inspect wordle

What this teaches:
  1. Typing real keyboard input into a React SPA (`wordlegame.org`) via `tapy act cdp://`.
  2. Polling DOM CSS state classes (letter-correct / letter-elsewhere / letter-absent) after animations.
  3. Same pattern applies to visual form validation, async UI state polling & E2E testing.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

TAPY = os.environ.get("TAPY_BIN", "tapy")
PORT = int(os.environ.get("TAPY_CDP_PORT", "9233"))
URL = "https://wordlegame.org/"

# Compact fallback dictionary if /usr/share/dict/words is unavailable (e.g. Windows / minimal Linux)
FALLBACK_WORDS = (
    "about above abuse actor acute admit adopt adult after again agent agree ahead alarm album alert alike alive "
    "allow alone along alter among anger angle angry apart apple apply arena argue arise array aside asset audio "
    "audit avoid award aware badly baker bases basic basis beach began begin begun being below bench bevel billy "
    "birth black blame blind block blood board boost booth bound brain brand bread break breed brief bring broad "
    "broke brown build built buyer cable calif carry catch cause chain chair chart chase cheap check chest chief "
    "child china chose civil claim class clean clear click clock close coach coast could count court cover craft "
    "crane crash cream crime cross crowd crown curve cycle daily dance dated dealt death debut delay depth doing "
    "doubt dozen draft drama drawn dream dress drill drink drive drove dying eager early earth eight elite empty "
    "enemy enjoy enter entry equal error event every exact exist extra faith false fault fiber field fifth fifty "
    "fight final first fixed flash fleet floor fluid focus force forth forty forum found frame frank fraud fresh "
    "front fruit fully funny giant given glass globe going grace grade grand grant grass great green gross group "
    "grown guard guess guest guide happy harry heart heavy hence henry horse hotel house human ideal image index "
    "inner input issue japan jimmy joint jones judge known label large laser later laugh layer learn lease least "
    "leave legal level lewis light limit links lives local logic loose lower lucky lunch lying magic major maker "
    "march maria match maybe mayor meant media metal might minor minus mixed model money month moral motor mount "
    "mouse mouth movie music needs never newly night noise north noted novel nurse occur ocean offer often order "
    "other ought paint panel paper party peace peter phase phone photo piece pilot pitch place plain plane plant "
    "plate point pound power press price pride prime print prior prize proof proud prove queen quick quiet quite "
    "radio raise range rapid ratio reach react ready refer right rival river robin roger roman rough round route "
    "royal rural scale scene scope score sense serve seven shall shape share sharp sheet shelf shell shift shirt "
    "shock shoot short shown sight since sixth sixty sized skill slate sleep slide small smart smile smith smoke "
    "solid solve sorry sound south space spare speak speed spend spent split spoke sport staff stage stake stand "
    "stare start state steam steel stick still stock stone stood store storm story strip stuck study stuff style "
    "sugar suite super sweet table taken taste taxes teach teeth terry texas thank theft their theme there these "
    "thick thing think third those three threw throw tight times tired title today topic total touch tough tower "
    "trace track trade train treat trend trial tried tries truck truly trust truth twice under undue union unity "
    "until upper upset urban usage usual valid value video virus visit vital voice waste watch water wheel where "
    "which while white whole whose woman women world worry worse worst worth would wound write wrong wrote yield "
    "young youth"
).split()


def load_words():
    for p in ("/usr/share/dict/words", "/usr/share/dict/american-english"):
        if os.path.exists(p):
            words = sorted({w.strip() for w in open(p, encoding="utf-8", errors="ignore")
                            if len(w.strip()) == 5 and w.strip().isalpha() and w.strip().islower()})
            if len(words) > 2000:
                return words
    return sorted(set(FALLBACK_WORDS))


def build_js(words):
    return r"""
(() => {
  if (window.__tapyWordle) clearInterval(window.__tapyWordle);
  const WORDS = __WORDS_JSON__;
  const old = document.getElementById("tapy-live-hud");
  if (old) old.remove();
  const hud = document.createElement("div");
  hud.id = "tapy-live-hud";
  hud.style.cssText = "position:fixed;right:20px;bottom:20px;z-index:2147483647;background:rgba(11,13,19,0.94);color:#F8FAFC;border:1px solid rgba(34,211,238,0.45);border-radius:14px;padding:12px 16px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;box-shadow:0 16px 40px rgba(0,0,0,0.45);min-width:290px;";
  hud.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px;">
      <span style="color:#22D3EE;font-weight:700;">● tapy × Wordle Entropy</span>
      <button id="tapy-stop" style="background:rgba(248,113,113,0.18);color:#F87171;border:1px solid rgba(248,113,113,0.4);border-radius:6px;padding:2px 8px;cursor:pointer;font-size:11px;">Stop</button>
    </div>
    <div id="tapy-hud-stats" style="color:#CBD5E1;">Loaded ${WORDS.length.toLocaleString()} words…</div>
  `;
  document.body.appendChild(hud);
  document.getElementById("tapy-stop").onclick = () => {
    clearInterval(window.__tapyWordle);
    document.getElementById("tapy-hud-stats").textContent = "Stopped (manual control).";
  };

  const scoreGuess = (g, s) => {
    const res = [0,0,0,0,0], rem = {};
    for (let i = 0; i < 5; i++) { if (g[i] === s[i]) res[i] = 2; else rem[s[i]] = (rem[s[i]] || 0) + 1; }
    for (let i = 0; i < 5; i++) if (res[i] === 0 && rem[g[i]] > 0) { res[i] = 1; rem[g[i]]--; }
    return res.join("");
  };
  const rankCandidates = (cands) => {
    if (cands.length <= 1) return cands;
    const pos = Array.from({length: 5}, () => ({})), glob = {};
    for (const w of cands) {
      const seen = new Set();
      for (let i = 0; i < 5; i++) { pos[i][w[i]] = (pos[i][w[i]] || 0) + 1; if (!seen.has(w[i])) { seen.add(w[i]); glob[w[i]] = (glob[w[i]] || 0) + 1; } }
    }
    return cands.map(w => {
      let sc = 0; const seen = new Set();
      for (let i = 0; i < 5; i++) { sc += (pos[i][w[i]] || 0) * 1.4; if (!seen.has(w[i])) { seen.add(w[i]); sc += (glob[w[i]] || 0) * 2.2; } }
      if (cands.length <= 120) {
        const b = {}; for (const s of cands) { const p = scoreGuess(w, s); b[p] = (b[p] || 0) + 1; }
        let ent = 0; for (const c of Object.values(b)) { const pr = c / cands.length; ent -= pr * Math.log2(pr); }
        sc = ent * 10000 + sc * 0.05;
      }
      return [w, sc];
    }).sort((a, b) => b[1] - a[1]).map(x => x[0]);
  };

  const pressKey = (k) => document.dispatchEvent(new KeyboardEvent("keydown", { key: k, bubbles: true }));
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  const readRow = (idx) => {
    const rows = document.querySelectorAll(".Row");
    if (!rows[idx]) return null;
    const cells = rows[idx].querySelectorAll(".Row-letter");
    if (cells.length < 5) return null;
    let pat = "";
    for (let i = 0; i < 5; i++) {
      const cls = cells[i].className;
      if (cls.includes("letter-correct")) pat += "2";
      else if (cls.includes("letter-elsewhere")) pat += "1";
      else if (cls.includes("letter-absent")) pat += "0";
      else return null;
    }
    return pat;
  };
  const countRows = () => { let n = 0; while (n < 6 && readRow(n)) n++; return n; };
  const waitRow = async (idx) => {
    const end = Date.now() + 1800;
    while (Date.now() < end) { const p = readRow(idx); if (p) return p; await sleep(60); }
    return null;
  };
  const clickNew = () => {
    const b = Array.from(document.querySelectorAll("button")).find(x => !x.closest("#tapy-live-hud") && /new game|play again|restart/i.test(x.textContent || ""));
    if (b) b.click(); else pressKey("Enter");
  };

  let cands = WORDS.slice(), tried = new Set(), solved = 0, round = 1, busy = false;
  window.__tapyWordle = setInterval(async () => {
    if (busy) return; busy = true;
    try {
      let row = countRows();
      const pool = cands.filter(w => !tried.has(w));
      const openers = ["slate", "crane", "trace", "stare"];
      const word = row === 0 ? openers[(round - 1) % openers.length] : (rankCandidates(pool)[0] || null);
      if (!word || row >= 6) {
        clickNew(); await sleep(1000); round++; cands = WORDS.slice(); tried = new Set(); return;
      }
      tried.add(word);
      const st = document.getElementById("tapy-hud-stats");
      if (st) st.textContent = `Round #${round} · Guessing ${word.toUpperCase()} · ${cands.length} left · Solved: ${solved}`;
      for (const ch of word) { pressKey(ch); await sleep(65); }
      pressKey("Enter");
      const pat = await waitRow(row);
      if (!pat) { for (let i = 0; i < 5; i++) { pressKey("Backspace"); await sleep(20); } cands = cands.filter(w => w !== word); return; }
      cands = cands.filter(w => scoreGuess(word, w) === pat);
      if (!cands.length) cands = WORDS.filter(w => scoreGuess(word, w) === pat);
      if (pat === "22222") {
        solved++;
        if (st) st.textContent = `★ SOLVED ${word.toUpperCase()}! Total solved: ${solved}`;
        await sleep(1700); clickNew(); await sleep(1000); round++; cands = WORDS.slice(); tried = new Set();
      }
    } finally { busy = false; }
  }, 240);
  return "WORDLE_ENTROPY_ON";
})()
""".replace("__WORDS_JSON__", json.dumps(words))


def find_chrome():
    for c in [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        shutil.which("google-chrome"), shutil.which("chromium"), shutil.which("chromium-browser"),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ]:
        if c and os.path.exists(c):
            return c
    return None


def prepare_clean_profile(profile):
    """Skip Chrome's First-Run / Sign-In / Welcome modal cleanly on macOS, Linux & Windows."""
    open(os.path.join(profile, "First Run"), "w").close()
    default_dir = os.path.join(profile, "Default")
    os.makedirs(default_dir, exist_ok=True)
    prefs = {
        "browser": {"has_seen_welcome_page": True, "check_default_browser": False},
        "profile": {"exit_type": "Normal"},
        "signin": {"allowed": False},
        "sync_promo": {"show_on_first_run_allowed": False},
    }
    with open(os.path.join(default_dir, "Preferences"), "w", encoding="utf-8") as f:
        json.dump(prefs, f)


def wait_cdp_page(port, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=1) as r:
                if r.status == 200:
                    tabs = json.loads(r.read().decode("utf-8", "ignore"))
                    pages = [t for t in tabs if t.get("type") == "page" and not str(t.get("url", "")).startswith("chrome://")]
                    if pages:
                        return True
        except Exception:
            pass
        time.sleep(0.25)
    return False


def wait_page_ready(port, selector, timeout=12.0):
    deadline = time.time() + timeout
    check_js = f'document.readyState === "complete" && !!document.querySelector({json.dumps(selector)}) ? "READY" : "WAIT"'
    while time.time() < deadline:
        res = subprocess.run([TAPY, "act", f"cdp://127.0.0.1:{port}", "eval", check_js, "-y"], text=True, capture_output=True)
        if "READY" in res.stdout:
            return True
        time.sleep(0.35)
    return False


def main():
    chrome = find_chrome()
    if not chrome:
        sys.exit("error: Chrome/Chromium/Brave not found.")
    words = load_words()
    profile = tempfile.mkdtemp(prefix="tapy-demo-wordle-")
    prepare_clean_profile(profile)
    print(f"\033[1;36m=== tapy Live Demo: Wordle Entropy Solver ({len(words):,} words) ===\033[0m")
    proc = subprocess.Popen(
        [
            chrome,
            f"--remote-debugging-port={PORT}",
            f"--user-data-dir={profile}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-fre",
            "--disable-signin-promo",
            "--password-store=basic",
            "--use-mock-keychain",
            "--window-size=1080,820",
            "--new-window",
            URL,
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        if not wait_cdp_page(PORT):
            sys.exit("error: Chrome CDP page tab did not come up in time.")
        subprocess.run([TAPY, "act", f"cdp://127.0.0.1:{PORT}", "navigate", URL, "-y"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_page_ready(PORT, ".Row-letter")
        print(f"$ {TAPY} act cdp://127.0.0.1:{PORT} eval \"solve_wordle_entropy()\" -y")
        out = subprocess.run([TAPY, "act", f"cdp://127.0.0.1:{PORT}", "eval", build_js(words), "-y"], text=True, capture_output=True)
        print(out.stdout.strip() or out.stderr.strip())
        print("\n\033[1;32mLive in your Chrome window!\033[0m Press Ctrl+C here or close Chrome to exit.")
        proc.wait()
    except KeyboardInterrupt:
        print("\nStopping demo…")
    finally:
        proc.terminate()
        shutil.rmtree(profile, ignore_errors=True)


if __name__ == "__main__":
    main()

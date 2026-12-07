#!/usr/bin/env python3
"""
tapy Live Demo: Expert Minesweeper (16x30) CSP + Subset Deduction Solver
Run:     tapy demo minesweeper
Inspect: tapy demo inspect minesweeper

What this teaches:
  1. Reading 480 live DOM cells in real time via `tapy act cdp://`.
  2. Dispatching precision left-click & right-click (contextmenu) MouseEvents.
  3. Same pattern automates legacy web admin portals, tables & spreadsheet UIs.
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
URL = "https://minesweeperonline.com/"

MS_JS = r"""
(() => {
  if (window.__tapyMS) clearInterval(window.__tapyMS);
  window.alert = () => {}; window.confirm = () => false; window.prompt = () => null;
  const old = document.getElementById("tapy-live-hud");
  if (old) old.remove();
  const hud = document.createElement("div");
  hud.id = "tapy-live-hud";
  hud.style.cssText = "position:fixed;right:20px;bottom:20px;z-index:2147483647;background:rgba(11,13,19,0.94);color:#F8FAFC;border:1px solid rgba(34,211,238,0.45);border-radius:14px;padding:12px 16px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;box-shadow:0 16px 40px rgba(0,0,0,0.45);min-width:290px;";
  hud.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px;">
      <span style="color:#22D3EE;font-weight:700;">● tapy × Minesweeper CSP</span>
      <button id="tapy-stop" style="background:rgba(248,113,113,0.18);color:#F87171;border:1px solid rgba(248,113,113,0.4);border-radius:6px;padding:2px 8px;cursor:pointer;font-size:11px;">Stop</button>
    </div>
    <div id="tapy-hud-stats" style="color:#CBD5E1;">Scanning 16×30 board…</div>
  `;
  document.body.appendChild(hud);
  document.getElementById("tapy-stop").onclick = () => {
    clearInterval(window.__tapyMS);
    document.getElementById("tapy-hud-stats").textContent = "Stopped (manual control).";
  };

  const allSq = Array.from(document.querySelectorAll("#game .square")).filter(el => el.offsetParent !== null);
  let maxR = 0, maxC = 0;
  allSq.forEach(el => {
    const m = el.id.match(/^(\d+)_(\d+)$/);
    if (m) { maxR = Math.max(maxR, +m[1]); maxC = Math.max(maxC, +m[2]); }
  });
  const R = maxR || 16, C = maxC || 30;
  const cellEl = (r, c) => document.getElementById(r + "_" + c);
  const leftClick = (el) => {
    el.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, cancelable: true, button: 0, buttons: 1 }));
    el.dispatchEvent(new MouseEvent("mouseup", { bubbles: true, cancelable: true, button: 0, buttons: 0 }));
  };
  const rightClick = (el) => {
    el.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, cancelable: true, button: 2, buttons: 2 }));
    el.dispatchEvent(new MouseEvent("mouseup", { bubbles: true, cancelable: true, button: 2, buttons: 0 }));
    el.dispatchEvent(new MouseEvent("contextmenu", { bubbles: true, cancelable: true, button: 2 }));
  };
  const neighbors = (r, c) => {
    const res = [];
    for (let dr = -1; dr <= 1; dr++) for (let dc = -1; dc <= 1; dc++) {
      if (!dr && !dc) continue;
      const nr = r + dr, nc = c + dc;
      if (nr >= 1 && nr <= R && nc >= 1 && nc <= C) res.push([nr, nc]);
    }
    return res;
  };
  const resetBoard = () => {
    const face = document.getElementById("face");
    if (face) leftClick(face);
    const mid = cellEl(Math.ceil(R / 2), Math.ceil(C / 2));
    if (mid) leftClick(mid);
  };
  resetBoard();

  let wins = 0, pauseTicks = 0;
  window.__tapyMS = setInterval(() => {
    if (pauseTicks > 0) { if (--pauseTicks === 0) resetBoard(); return; }
    const face = document.getElementById("face");
    if (face && (face.className.includes("facedead") || face.className.includes("facewin"))) {
      if (face.className.includes("facewin")) { wins++; pauseTicks = 14; }
      else pauseTicks = 5;
      return;
    }
    const grid = {}, blanks = [], numbered = [];
    let openCount = 0, flagCount = 0;
    for (let r = 1; r <= R; r++) for (let c = 1; c <= C; c++) {
      const el = cellEl(r, c);
      if (!el) continue;
      const cls = el.className;
      if (cls.includes("bombflagged")) { grid[r+"_"+c] = "F"; flagCount++; }
      else if (cls.includes("blank")) { grid[r+"_"+c] = "B"; blanks.push([r, c]); }
      else { const m = cls.match(/open(\d)/); const n = m ? +m[1] : 0; grid[r+"_"+c] = n; openCount++; if (n > 0) numbered.push([r, c, n]); }
    }
    const pct = Math.min(100, Math.round(((openCount + flagCount) / (R * C)) * 100));
    const st = document.getElementById("tapy-hud-stats");
    if (st) st.textContent = `Open: ${openCount} · Flags: ${flagCount} · ${pct}% · Wins: ${wins}`;

    const toFlag = new Set(), toOpen = new Set(), constraints = [];
    for (const [r, c, n] of numbered) {
      let flags = 0; const unk = [];
      for (const [nr, nc] of neighbors(r, c)) {
        const v = grid[nr+"_"+nc];
        if (v === "F") flags++; else if (v === "B") unk.push(nr+"_"+nc);
      }
      if (!unk.length) continue;
      const rem = n - flags;
      if (rem === 0) unk.forEach(k => toOpen.add(k));
      else if (rem === unk.length) unk.forEach(k => toFlag.add(k));
      else if (rem > 0) constraints.push({ set: new Set(unk), rem });
    }
    if (!toFlag.size && !toOpen.size) {
      for (let i = 0; i < constraints.length; i++) for (let j = 0; j < constraints.length; j++) {
        if (i === j) continue;
        const A = constraints[i], B = constraints[j];
        if (A.set.size >= B.set.size) continue;
        let sub = true; for (const k of A.set) if (!B.set.has(k)) { sub = false; break; }
        if (!sub) continue;
        const diff = [...B.set].filter(k => !A.set.has(k));
        if (B.rem - A.rem === 0) diff.forEach(k => toOpen.add(k));
        else if (B.rem - A.rem === diff.length) diff.forEach(k => toFlag.add(k));
      }
    }
    if (toFlag.size || toOpen.size) {
      let acted = 0;
      for (const k of toFlag) { if (acted >= 2) break; const el = document.getElementById(k); if (el && el.className.includes("blank")) { rightClick(el); acted++; } }
      for (const k of toOpen) { if (acted >= 4) break; const el = document.getElementById(k); if (el && el.className.includes("blank")) { leftClick(el); acted++; } }
      return;
    }
    if (blanks.length) {
      const pick = blanks[Math.floor(Math.random() * blanks.length)];
      const el = cellEl(pick[0], pick[1]);
      if (el) leftClick(el);
    }
  }, 130);
  return "MINESWEEPER_CSP_ON";
})()
"""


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
    profile = tempfile.mkdtemp(prefix="tapy-demo-ms-")
    prepare_clean_profile(profile)
    print("\033[1;36m=== tapy Live Demo: Expert Minesweeper CSP Solver ===\033[0m")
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
            "--window-size=1100,760",
            "--new-window",
            URL,
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        if not wait_cdp_page(PORT):
            sys.exit("error: Chrome CDP page tab did not come up in time.")
        subprocess.run([TAPY, "act", f"cdp://127.0.0.1:{PORT}", "navigate", URL, "-y"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_page_ready(PORT, "#game .square")
        print(f"$ {TAPY} act cdp://127.0.0.1:{PORT} eval \"solve_minesweeper_csp()\" -y")
        out = subprocess.run([TAPY, "act", f"cdp://127.0.0.1:{PORT}", "eval", MS_JS, "-y"], text=True, capture_output=True)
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

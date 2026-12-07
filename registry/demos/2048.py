#!/usr/bin/env python3
"""
tapy Live Demo: 2048 Live Expectimax AI (live visible browser)
Run:     tapy demo 2048
Inspect: tapy demo inspect 2048

What this teaches:
  1. Parsing structured grid state directly from live CSS classes (.tile-position-X-Y).
  2. Running real-time Expectimax lookahead and firing native Arrow KeyboardEvents.
  3. Same pattern applies to automating multi-step web dashboards & interactive grids.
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
URL = "https://2048game.com/"

AI_2048_JS = r"""
(() => {
  if (window.__tapy2048) clearInterval(window.__tapy2048);
  const old = document.getElementById("tapy-live-hud");
  if (old) old.remove();
  const hud = document.createElement("div");
  hud.id = "tapy-live-hud";
  hud.style.cssText = "position:fixed;right:20px;bottom:20px;z-index:2147483647;background:rgba(11,13,19,0.94);color:#F8FAFC;border:1px solid rgba(34,211,238,0.45);border-radius:14px;padding:12px 16px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;box-shadow:0 16px 40px rgba(0,0,0,0.45);min-width:265px;";
  hud.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px;">
      <span style="color:#22D3EE;font-weight:700;">● tapy × 2048 Expectimax</span>
      <button id="tapy-stop" style="background:rgba(248,113,113,0.18);color:#F87171;border:1px solid rgba(248,113,113,0.4);border-radius:6px;padding:2px 8px;cursor:pointer;font-size:11px;">Stop</button>
    </div>
    <div id="tapy-hud-stats" style="color:#CBD5E1;">Reading live DOM tiles…</div>
  `;
  document.body.appendChild(hud);
  document.getElementById("tapy-stop").onclick = () => {
    clearInterval(window.__tapy2048);
    document.getElementById("tapy-hud-stats").textContent = "Stopped (manual control).";
  };

  const readGrid = () => {
    const g = [[0,0,0,0],[0,0,0,0],[0,0,0,0],[0,0,0,0]];
    document.querySelectorAll(".tile-container .tile").forEach(el => {
      const mVal = el.className.match(/tile-(\d+)/);
      const mPos = el.className.match(/tile-position-(\d)-(\d)/);
      if (mVal && mPos) {
        const val = +mVal[1], col = +mPos[1] - 1, row = +mPos[2] - 1;
        if (row >= 0 && row < 4 && col >= 0 && col < 4 && val > g[row][col]) g[row][col] = val;
      }
    });
    return g;
  };
  const slideRow = (row) => {
    const arr = row.filter(v => v !== 0);
    let gain = 0;
    for (let i = 0; i < arr.length - 1; i++) {
      if (arr[i] === arr[i+1]) { arr[i] *= 2; gain += arr[i]; arr.splice(i+1, 1); }
    }
    while (arr.length < 4) arr.push(0);
    return [arr, gain];
  };
  const simMove = (g, dir) => {
    let ng = g.map(r => r.slice()), moved = false, gain = 0;
    const rot = (m) => m[0].map((_, c) => m.map(r => r[c]).reverse());
    const times = [3, 2, 1, 0][dir];
    for (let k = 0; k < times; k++) ng = rot(ng);
    for (let r = 0; r < 4; r++) {
      const [nr, gn] = slideRow(ng[r]);
      if (nr.some((v, i) => v !== ng[r][i])) moved = true;
      ng[r] = nr; gain += gn;
    }
    for (let k = 0; k < (4 - times) % 4; k++) ng = rot(ng);
    return { grid: ng, moved, gain };
  };
  const W = [[65536,32768,16384,8192],[512,1024,2048,4096],[256,128,64,32],[2,4,8,16]];
  const evalGrid = (g) => {
    let score = 0, empties = 0, smooth = 0;
    for (let r = 0; r < 4; r++) for (let c = 0; c < 4; c++) {
      const v = g[r][c];
      if (!v) { empties++; continue; }
      score += v * W[r][c];
      if (c < 3 && g[r][c+1]) smooth -= Math.abs(Math.log2(v) - Math.log2(g[r][c+1])) * 400;
      if (r < 3 && g[r+1][c]) smooth -= Math.abs(Math.log2(v) - Math.log2(g[r+1][c])) * 400;
    }
    return score + empties * 12000 + smooth;
  };
  const expectimax = (g, depth) => {
    if (depth === 0) return evalGrid(g);
    let best = -1e18, any = false;
    for (let d = 0; d < 4; d++) {
      const res = simMove(g, d);
      if (!res.moved) continue;
      any = true;
      let val = evalGrid(res.grid) + res.gain * 500;
      if (depth > 1) {
        const empties = [];
        for (let r = 0; r < 4; r++) for (let c = 0; c < 4; c++) if (!res.grid[r][c]) empties.push([r, c]);
        if (empties.length) {
          let avg = 0;
          const sample = empties.slice(0, 6);
          for (const [er, ec] of sample) { res.grid[er][ec] = 2; avg += expectimax(res.grid, depth - 1); res.grid[er][ec] = 0; }
          val = avg / sample.length + res.gain * 500;
        }
      }
      if (val > best) best = val;
    }
    return any ? best : -1e15;
  };
  const KEYS = [38, 39, 40, 37], NAMES = ["↑ UP", "→ RIGHT", "↓ DOWN", "← LEFT"];
  let moves = 0;
  window.__tapy2048 = setInterval(() => {
    const retry = document.querySelector(".game-over .retry-button");
    if (retry) { retry.click(); return; }
    const g = readGrid();
    let bestDir = -1, bestVal = -1e18;
    for (let d = 0; d < 4; d++) {
      const res = simMove(g, d);
      if (!res.moved) continue;
      const val = expectimax(res.grid, 2) + res.gain * 500;
      if (val > bestVal) { bestVal = val; bestDir = d; }
    }
    if (bestDir < 0) return;
    const kc = KEYS[bestDir];
    const e = new KeyboardEvent("keydown", { keyCode: kc, which: kc, bubbles: true });
    Object.defineProperty(e, "keyCode", { get: () => kc });
    Object.defineProperty(e, "which", { get: () => kc });
    document.dispatchEvent(e);
    moves++;
    const maxTile = Math.max(...g.flat());
    const sc = (document.querySelector(".score-container") || {}).textContent || "0";
    const st = document.getElementById("tapy-hud-stats");
    if (st) st.textContent = `Moves: ${moves} · Max Tile: ${maxTile} · Last: ${NAMES[bestDir]} · Score: ${parseInt(sc,10)||0}`;
  }, 120);
  return "2048_EXPECTIMAX_ON";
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
    profile = tempfile.mkdtemp(prefix="tapy-demo-2048-")
    prepare_clean_profile(profile)
    print("\033[1;36m=== tapy Live Demo: 2048 Expectimax AI ===\033[0m")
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
            "--window-size=1100,820",
            "--new-window",
            URL,
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        if not wait_cdp_page(PORT):
            sys.exit("error: Chrome CDP page tab did not come up in time.")
        subprocess.run([TAPY, "act", f"cdp://127.0.0.1:{PORT}", "navigate", URL, "-y"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_page_ready(PORT, ".tile-container")
        print(f"$ {TAPY} act cdp://127.0.0.1:{PORT} eval \"play_2048_expectimax()\" -y")
        out = subprocess.run([TAPY, "act", f"cdp://127.0.0.1:{PORT}", "eval", AI_2048_JS, "-y"], text=True, capture_output=True)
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

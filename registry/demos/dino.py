#!/usr/bin/env python3
"""
tapy Live Demo: Chrome Dino 60 FPS Autopilot (live visible browser)
Run:     tapy demo dino
Inspect: tapy demo inspect dino

What this teaches:
  1. Connecting `tapy act cdp://...` to a real Chrome tab (zero Playwright/Node).
  2. Reading live canvas/game state at 60 Hz and dispatching real KeyboardEvents.
  3. Same pattern adapts to real-time browser monitoring & canvas/WebGL QA.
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
URL = "https://chromedino.com/"

DINO_JS = r"""
(() => {
  if (window.__tapyDino) clearInterval(window.__tapyDino);
  const r = window.Runner && Runner.instance_;
  if (!r) return "ERROR: Runner.instance_ not found — make sure chromedino.com finished loading.";

  const old = document.getElementById("tapy-live-hud");
  if (old) old.remove();
  const hud = document.createElement("div");
  hud.id = "tapy-live-hud";
  hud.style.cssText = "position:fixed;right:20px;bottom:20px;z-index:2147483647;background:rgba(11,13,19,0.92);color:#F8FAFC;border:1px solid rgba(34,211,238,0.45);border-radius:14px;padding:12px 16px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;box-shadow:0 16px 40px rgba(0,0,0,0.45);min-width:250px;";
  hud.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px;">
      <span style="color:#22D3EE;font-weight:700;">● tapy × Chrome Dino</span>
      <button id="tapy-stop" style="background:rgba(248,113,113,0.18);color:#F87171;border:1px solid rgba(248,113,113,0.4);border-radius:6px;padding:2px 8px;cursor:pointer;font-size:11px;">Stop</button>
    </div>
    <div id="tapy-hud-stats" style="color:#CBD5E1;">Starting runner…</div>
  `;
  document.body.appendChild(hud);
  document.getElementById("tapy-stop").onclick = () => {
    clearInterval(window.__tapyDino);
    document.getElementById("tapy-hud-stats").textContent = "Autopilot stopped (manual control).";
  };

  const fireKey = (type, kc) => {
    const e = new KeyboardEvent(type, { key: kc === 32 ? " " : "ArrowDown", code: kc === 32 ? "Space" : "ArrowDown", bubbles: true });
    Object.defineProperty(e, "keyCode", { get: () => kc });
    Object.defineProperty(e, "which", { get: () => kc });
    document.dispatchEvent(e);
  };
  if (!r.activated) { fireKey("keydown", 32); setTimeout(() => fireKey("keyup", 32), 80); }
  else { if (r.paused) r.play(); r.restart(); }

  let jumps = 0;
  window.__tapyDino = setInterval(() => {
    if (r.crashed) { r.restart(); return; }
    if (!r.activated || r.paused) return;
    const score = Math.round(r.distanceRan * 0.025);
    const obs = r.horizon.obstacles.find(o => o.xPos + o.width > r.tRex.xPos);
    const st = document.getElementById("tapy-hud-stats");
    if (st) st.textContent = `Score: ${score} · Jumps: ${jumps} · Speed: ${r.currentSpeed.toFixed(1)}×`;
    if (!obs) return;
    const dist = obs.xPos - r.tRex.xPos;
    const lead = Math.min(220, 92 + r.currentSpeed * 11.5);
    if (dist > 0 && dist < lead) {
      if (obs.yPos > 75 && !r.tRex.jumping) {
        jumps++;
        r.tRex.startJump(r.currentSpeed);
      } else if (obs.yPos >= 45 && obs.yPos <= 75 && !r.tRex.ducking) {
        r.tRex.setDuck(true);
        setTimeout(() => r.tRex.setDuck(false), 320);
      }
    }
  }, 16);
  return "DINO_AUTOPILOT_ON";
})()
"""


def find_chrome():
    candidates = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        shutil.which("google-chrome"),
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
        shutil.which("brave-browser"),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for c in candidates:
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


def wait_page_ready(port, timeout=12.0):
    deadline = time.time() + timeout
    check_js = 'document.readyState === "complete" && !!(window.Runner && Runner.instance_) ? "READY" : "WAIT"'
    while time.time() < deadline:
        res = subprocess.run([TAPY, "act", f"cdp://127.0.0.1:{port}", "eval", check_js, "-y"], text=True, capture_output=True)
        if "READY" in res.stdout:
            return True
        time.sleep(0.35)
    return False


def main():
    chrome = find_chrome()
    if not chrome:
        sys.exit("error: Chrome/Chromium/Brave not found in standard paths.")

    profile = tempfile.mkdtemp(prefix="tapy-demo-dino-")
    prepare_clean_profile(profile)
    print(f"\033[1;36m=== tapy Live Demo: Chrome Dino Autopilot ===\033[0m")
    print(f"Launching isolated Chrome window on cdp://127.0.0.1:{PORT} (your personal tabs are untouched)…")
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
            "--window-size=1100,720",
            "--new-window",
            URL,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        if not wait_cdp_page(PORT):
            sys.exit("error: Chrome CDP page tab did not come up in time.")
        subprocess.run([TAPY, "act", f"cdp://127.0.0.1:{PORT}", "navigate", URL, "-y"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_page_ready(PORT)
        print(f"$ {TAPY} act cdp://127.0.0.1:{PORT} eval \"dino_autopilot()\" -y")
        out = subprocess.run([TAPY, "act", f"cdp://127.0.0.1:{PORT}", "eval", DINO_JS, "-y"], text=True, capture_output=True)
        print(out.stdout.strip() or out.stderr.strip())
        print("\n\033[1;32mLive in your Chrome window!\033[0m Watch the bottom-right HUD or press Ctrl+C here to close.")
        proc.wait()
    except KeyboardInterrupt:
        print("\nStopping demo…")
    finally:
        proc.terminate()
        shutil.rmtree(profile, ignore_errors=True)


if __name__ == "__main__":
    main()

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


def wait_cdp(port, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=1) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def main():
    chrome = find_chrome()
    if not chrome:
        sys.exit("error: Chrome/Chromium/Brave not found in standard paths.")

    profile = tempfile.mkdtemp(prefix="tapy-demo-dino-")
    print(f"\033[1;36m=== tapy Live Demo: Chrome Dino Autopilot ===\033[0m")
    print(f"Launching isolated Chrome window on cdp://127.0.0.1:{PORT} (your personal tabs are untouched)…")
    proc = subprocess.Popen(
        [chrome, f"--remote-debugging-port={PORT}", f"--user-data-dir={profile}", "--window-size=1100,720", URL],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        if not wait_cdp(PORT):
            sys.exit("error: Chrome CDP endpoint did not come up in time.")
        time.sleep(2.5)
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

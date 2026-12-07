#!/usr/bin/env python3
"""
tapy Live Demo: Flappy Bird 60 Hz Real-Time Reflex AI (live visible browser)
Run:     tapy demo flappy
Inspect: tapy demo inspect flappy

What this teaches:
  1. High-frequency (60 Hz) DOM bounding-box tracking via `getBoundingClientRect()`.
  2. Real-time target-altitude laser overlay + sub-frame input actuation via `cdp://`.
  3. Same pattern monitors live dashboards, charts, and animated browser apps.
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
URL = "https://nebezb.com/floppybird/"

FLAPPY_JS = r"""
(() => {
  if (window.__tapyFlappy) clearInterval(window.__tapyFlappy);
  const old = document.getElementById("tapy-live-hud");
  if (old) old.remove();
  const hud = document.createElement("div");
  hud.id = "tapy-live-hud";
  hud.style.cssText = "position:fixed;right:20px;bottom:20px;z-index:2147483647;background:rgba(11,13,19,0.94);color:#F8FAFC;border:1px solid rgba(34,211,238,0.45);border-radius:14px;padding:12px 16px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;box-shadow:0 16px 40px rgba(0,0,0,0.45);min-width:265px;";
  hud.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px;">
      <span style="color:#22D3EE;font-weight:700;">● tapy × Flappy 60Hz AI</span>
      <button id="tapy-stop" style="background:rgba(248,113,113,0.18);color:#F87171;border:1px solid rgba(248,113,113,0.4);border-radius:6px;padding:2px 8px;cursor:pointer;font-size:11px;">Stop</button>
    </div>
    <div id="tapy-hud-stats" style="color:#CBD5E1;">Locking onto #player &amp; .pipe…</div>
  `;
  document.body.appendChild(hud);
  document.getElementById("tapy-stop").onclick = () => {
    clearInterval(window.__tapyFlappy);
    document.getElementById("tapy-hud-stats").textContent = "Stopped (manual control).";
  };

  const fly = document.getElementById("flyarea");
  let guide = document.getElementById("tapy-alt-guide");
  if (fly && !guide) {
    guide = document.createElement("div");
    guide.id = "tapy-alt-guide";
    guide.style.cssText = "position:absolute;left:0;right:0;top:220px;height:2px;background:#22D3EE;box-shadow:0 0 10px #22D3EE;pointer-events:none;z-index:999;";
    fly.appendChild(guide);
  }

  let flaps = 0, lastFlap = 0;
  const flap = () => {
    flaps++;
    if (typeof window.screenClick === "function") window.screenClick();
    else document.dispatchEvent(new KeyboardEvent("keydown", { key: " ", code: "Space", keyCode: 32, which: 32, bubbles: true }));
  };
  flap();

  window.__tapyFlappy = setInterval(() => {
    const replay = document.querySelector("#replay");
    if (replay && replay.offsetParent !== null && getComputedStyle(replay).opacity !== "0") { replay.click(); return; }
    const player = document.getElementById("player"), area = document.getElementById("flyarea");
    if (!player || !area) return;
    const fRect = area.getBoundingClientRect(), pRect = player.getBoundingClientRect();
    const birdY = pRect.top - fRect.top + pRect.height / 2, birdX = pRect.left - fRect.left;

    let targetY = fRect.height * 0.48, bestPipe = null;
    for (const p of document.querySelectorAll(".pipe")) {
      const pr = p.getBoundingClientRect();
      if (pr.right - fRect.left > birdX - 4 && (!bestPipe || pr.left < bestPipe.getBoundingClientRect().left)) bestPipe = p;
    }
    if (bestPipe) {
      const u = bestPipe.querySelector(".pipe_upper"), l = bestPipe.querySelector(".pipe_lower");
      if (u && l) {
        const gTop = u.getBoundingClientRect().bottom - fRect.top;
        const gBot = l.getBoundingClientRect().top - fRect.top;
        targetY = gTop + (gBot - gTop) * 0.62;
      }
    }
    if (guide) guide.style.top = Math.round(targetY) + "px";
    const now = Date.now();
    if (birdY > targetY && now - lastFlap > 115) { flap(); lastFlap = now; }
    const sc = typeof window.score === "number" ? window.score : 0;
    const st = document.getElementById("tapy-hud-stats");
    if (st) st.textContent = `Pipes: ${sc} · Flaps: ${flaps} · Y: ${Math.round(birdY)} / ${Math.round(targetY)}`;
  }, 16);
  return "FLAPPY_60HZ_ON";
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
    profile = tempfile.mkdtemp(prefix="tapy-demo-flappy-")
    prepare_clean_profile(profile)
    print("\033[1;36m=== tapy Live Demo: Flappy Bird 60 Hz Reflex AI ===\033[0m")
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
            "--window-size=960,740",
            "--new-window",
            URL,
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        if not wait_cdp_page(PORT):
            sys.exit("error: Chrome CDP page tab did not come up in time.")
        subprocess.run([TAPY, "act", f"cdp://127.0.0.1:{PORT}", "navigate", URL, "-y"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_page_ready(PORT, "#flyarea")
        print(f"$ {TAPY} act cdp://127.0.0.1:{PORT} eval \"flappy_60hz_ai()\" -y")
        out = subprocess.run([TAPY, "act", f"cdp://127.0.0.1:{PORT}", "eval", FLAPPY_JS, "-y"], text=True, capture_output=True)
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

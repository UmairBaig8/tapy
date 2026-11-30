use std::process::Command;

use crate::drivers::browser::parse_fill_payload;
use crate::drivers::{
    truncate, ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection,
};
use crate::json::escape_json_str;

/// Native macOS Desktop App driver for `app://<bundle_id_or_name>` targets.
/// Supports both zero-popup inspection (`lsappinfo`) and deep GUI control via `System Events`
/// (`menus`, `ui_tree`, `click`, `menu`, `type`, `shortcut`, `focus`, `open_url`, `quit`).
pub struct AppDriver;

impl TargetDriver for AppDriver {
    fn name(&self) -> &'static str {
        "app"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("app://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        let app_id = extract_app_id(uri)?;
        #[cfg(not(target_os = "macos"))]
        {
            return Err(format!(
                "Desktop app driver currently supports macOS (target: {app_id})"
            ));
        }

        #[cfg(target_os = "macos")]
        {
            let info = query_lsappinfo(app_id).unwrap_or_else(|| format!("Bundle/App: {app_id}"));
            let mut details = info;

            if let Ok(wins) = list_app_windows(app_id) {
                if !wins.is_empty() {
                    details.push_str(&format!("\n\n--- Open Windows ---\n{wins}"));
                }
            }

            if is_supported_browser(app_id) {
                if let Ok(tab) = read_browser_active_tab(app_id) {
                    details.push_str(&format!("\n\n--- Active Browser Tab ---\n{tab}"));
                }
            }

            let mut caps = vec![
                "info (read) — app bundle, PID, and state".into(),
                "windows (read) — list open window titles".into(),
                "menus (read) — list top-level menu bar items (Accessibility)".into(),
                "ui_tree (read) — list front-window buttons, inputs & labels (Accessibility)".into(),
                "focus (mutate) — bring app to front".into(),
                "click <button_name> (mutate) — click a named button in front window".into(),
                "menu <Menu > Item> (mutate) — trigger a menu bar command (e.g. File > Save)".into(),
                "type <text> (mutate) — type text into focused field".into(),
                "shortcut <mods+key> (mutate) — press hotkey (e.g. cmd+s, cmd+shift+p, enter)".into(),
                "open_url <url> (mutate) — open URL/file in this app".into(),
                "quit (destructive) — quit the application".into(),
            ];
            if is_supported_browser(app_id) {
                caps.insert(2, "active_tab (read) — read active tab title & URL".into());
                caps.insert(
                    3,
                    "read_page (read) — read in-page DOM buttons, inputs & text from active tab (no CDP needed)".into(),
                );
                caps.insert(
                    4,
                    "click_page <css_or_text> (mutate) — click an in-page button/link in active tab".into(),
                );
                caps.insert(
                    5,
                    "fill_page <css> = <value> (mutate) — fill an input in active tab".into(),
                );
                caps.insert(
                    6,
                    "eval_js <js> (mutate) — run JavaScript in active browser tab".into(),
                );
            }

            Ok(TargetIntrospection {
                uri: uri.to_string(),
                driver: self.name(),
                summary: format!("macOS Desktop Application ({app_id})"),
                capabilities: caps,
                details: truncate(&details, 2800),
            })
        }
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        match req.action.trim().to_ascii_lowercase().as_str() {
            "info" | "windows" | "active_tab" | "tab" | "list" | "menus" | "ui_tree" | "ui"
            | "read_page" | "page" => SafetyTier::Read,
            "focus" | "activate" | "open_url" | "open" | "click" | "menu" | "type" | "keystroke"
            | "shortcut" | "hotkey" | "click_page" | "fill_page" | "eval_js" => SafetyTier::Mutate,
            "quit" | "kill" | "close" => SafetyTier::Destructive,
            _ => SafetyTier::Mutate,
        }
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        let app_id = extract_app_id(&req.uri)?;
        let action = req.action.trim().to_ascii_lowercase();
        let tier = self.classify_safety(req);

        #[cfg(not(target_os = "macos"))]
        {
            let _ = (app_id, action, tier);
            return Err("Desktop app driver currently supports macOS only.".to_string());
        }

        #[cfg(target_os = "macos")]
        {
            let output = match action.as_str() {
                "info" => query_lsappinfo(app_id)
                    .ok_or_else(|| format!("Application '{app_id}' is not currently running"))?,
                "windows" => list_app_windows(app_id)?,
                "active_tab" | "tab" => read_browser_active_tab(app_id)?,
                "read_page" | "page" => read_browser_page_dom(app_id)?,
                "click_page" => {
                    let target = req.payload.trim();
                    if target.is_empty() {
                        return Err("click_page requires a CSS selector or visible button text".into());
                    }
                    click_browser_page(app_id, target)?
                }
                "fill_page" => {
                    let (sel, val) = parse_fill_payload(&req.payload)?;
                    fill_browser_page(app_id, &sel, &val)?
                }
                "eval_js" => {
                    let js = req.payload.trim();
                    if js.is_empty() {
                        return Err("eval_js requires JavaScript code in payload".into());
                    }
                    eval_browser_js(app_id, js)?
                }
                "menus" => list_app_menus(app_id)?,
                "ui_tree" | "ui" => read_ui_tree(app_id)?,
                "focus" | "activate" => focus_app(app_id)?,
                "click" => {
                    let btn = req.payload.trim();
                    if btn.is_empty() {
                        return Err("click requires a button name in payload".to_string());
                    }
                    click_ui_button(app_id, btn)?
                }
                "menu" => {
                    let path = req.payload.trim();
                    if path.is_empty() {
                        return Err("menu requires a path like 'File > Save'".to_string());
                    }
                    trigger_menu_path(app_id, path)?
                }
                "type" | "keystroke" => {
                    if req.payload.is_empty() {
                        return Err("type requires text in payload".to_string());
                    }
                    type_into_app(app_id, &req.payload)?
                }
                "shortcut" | "hotkey" => {
                    let combo = req.payload.trim();
                    if combo.is_empty() {
                        return Err("shortcut requires a combo like 'cmd+s' or 'cmd+shift+p'".to_string());
                    }
                    press_shortcut(app_id, combo)?
                }
                "open_url" | "open" => {
                    let target = req.payload.trim();
                    if target.is_empty() {
                        return Err("open_url requires a URL or file path in payload".to_string());
                    }
                    open_in_app(app_id, target)?
                }
                "quit" => quit_app(app_id)?,
                other => {
                    return Err(format!(
                        "Unsupported app action '{other}' (supported: info, windows, menus, ui_tree, active_tab, focus, click, menu, type, shortcut, open_url, quit)"
                    ));
                }
            };

            Ok(ActionResult {
                ok: true,
                tier,
                output: truncate(&output, 3500),
            })
        }
    }
}

fn extract_app_id(uri: &str) -> Result<&str, String> {
    uri.strip_prefix("app://")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Invalid app URI: {uri}"))
}

fn is_supported_browser(app_id: &str) -> bool {
    let low = app_id.to_ascii_lowercase();
    low.contains("chrome")
        || low.contains("safari")
        || low.contains("brave")
        || low.contains("arc")
}

/// Parses a shortcut spec like `cmd+shift+p` or `enter` into `(key_or_code_expr, modifiers)`.
pub fn parse_shortcut_spec(combo: &str) -> Result<(String, Vec<&'static str>), String> {
    let parts: Vec<String> = combo
        .split('+')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Err("Empty shortcut".to_string());
    }

    let mut mods = Vec::new();
    for m in &parts[..parts.len() - 1] {
        match m.as_str() {
            "cmd" | "command" | "meta" => mods.push("command down"),
            "shift" => mods.push("shift down"),
            "alt" | "opt" | "option" => mods.push("option down"),
            "ctrl" | "control" => mods.push("control down"),
            other => return Err(format!("Unknown modifier '{other}' (use cmd, shift, opt, ctrl)")),
        }
    }

    let key = parts.last().unwrap().as_str();
    let expr = match key {
        "enter" | "return" => "key code 36".to_string(),
        "tab" => "key code 48".to_string(),
        "space" => "key code 49".to_string(),
        "delete" | "backspace" => "key code 51".to_string(),
        "esc" | "escape" => "key code 53".to_string(),
        "left" => "key code 123".to_string(),
        "right" => "key code 124".to_string(),
        "down" => "key code 125".to_string(),
        "up" => "key code 126".to_string(),
        k if k.chars().count() == 1 => {
            let escaped = k.replace('\\', "\\\\").replace('"', "\\\"");
            format!("keystroke \"{escaped}\"")
        }
        other => return Err(format!("Unsupported key '{other}'")),
    };

    Ok((expr, mods))
}

#[cfg(target_os = "macos")]
fn query_lsappinfo(app_id: &str) -> Option<String> {
    let out = Command::new("lsappinfo")
        .args(["info", "-app", app_id])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.contains("LSDisplayName")
            || t.contains("CFBundleIdentifier")
            || t.contains("pid =")
            || t.contains("bundle path")
            || t.contains("executable path")
            || t.starts_with('"') && t.contains("ASN:")
        {
            lines.push(t.to_string());
        }
    }
    if lines.is_empty() {
        None
    } else {
        Some(lines.join("\n"))
    }
}

#[cfg(target_os = "macos")]
fn resolve_process_selector(app_id: &str) -> String {
    let id = escape_as(app_id);
    if app_id.contains('.') {
        format!("(first application process whose bundle identifier is \"{id}\")")
    } else {
        format!("application process \"{id}\"")
    }
}

#[cfg(target_os = "macos")]
fn run_osascript(script: &str) -> Result<String, String> {
    let out = Command::new("osascript")
        .args(["-e", script])
        .output()
        .map_err(|e| format!("failed to run osascript: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        if stderr.contains("1002") || stderr.contains("not allowed assistive access") {
            return Err(
                "macOS Accessibility permission required: enable your terminal app in System Settings -> Privacy & Security -> Accessibility."
                    .to_string(),
            );
        }
        return Err(if stderr.is_empty() {
            format!("osascript exited with {}", out.status)
        } else {
            stderr
        });
    }
    Ok(stdout)
}

#[cfg(target_os = "macos")]
fn escape_as(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(target_os = "macos")]
fn list_app_windows(app_id: &str) -> Result<String, String> {
    let id = escape_as(app_id);
    let script = format!("tell application id \"{id}\" to get name of every window");
    let raw = run_osascript(&script)?;
    if raw.is_empty() {
        Ok("(no open windows reported)".to_string())
    } else {
        Ok(raw)
    }
}

#[cfg(target_os = "macos")]
fn list_app_menus(app_id: &str) -> Result<String, String> {
    let proc_sel = resolve_process_selector(app_id);
    let script = format!(
        "tell application \"System Events\"\n\
         set p to {proc_sel}\n\
         set out to {{}}\n\
         repeat with mb in menu bar items of menu bar 1 of p\n\
           set mname to name of mb\n\
           try\n\
             set itemsList to name of every menu item of menu 1 of mb\n\
             set cleanItems to {{}}\n\
             repeat with itm in itemsList\n\
               if itm is not missing value then set end of cleanItems to (itm as text)\n\
             end repeat\n\
             set AppleScript's text item delimiters to \", \"\n\
             set end of out to mname & \": \" & (cleanItems as text)\n\
           end try\n\
         end repeat\n\
         set AppleScript's text item delimiters to linefeed\n\
         return out as text\n\
         end tell"
    );
    run_osascript(&script)
}

#[cfg(target_os = "macos")]
fn read_ui_tree(app_id: &str) -> Result<String, String> {
    let proc_sel = resolve_process_selector(app_id);
    let script = format!(
        "tell application \"System Events\"\n\
         set p to {proc_sel}\n\
         if (count of windows of p) is 0 then return \"(no open windows)\"\n\
         set w to front window of p\n\
         set out to {{\"Window: \" & (name of w)}}\n\
         try\n\
           set btns to name of every button of w\n\
           repeat with b in btns\n\
             if b is not missing value then set end of out to \"[button] \" & (b as text)\n\
           end repeat\n\
         end try\n\
         try\n\
           set fields to entire contents of w\n\
           set seen to 0\n\
           repeat with el in fields\n\
             if seen >= 40 then exit repeat\n\
             set r to role of el\n\
             if r is in {{\"AXButton\", \"AXTextField\", \"AXTextArea\", \"AXPopUpButton\", \"AXCheckBox\", \"AXMenuButton\"}} then\n\
               set label to \"\"\n\
               try\n\
                 if (name of el) is not missing value then set label to (name of el as text)\n\
               end try\n\
               if label is \"\" then\n\
                 try\n\
                   if (description of el) is not missing value then set label to (description of el as text)\n\
                 end try\n\
               end if\n\
               if label is not \"\" then\n\
                 set end of out to \"[\" & r & \"] \" & label\n\
                 set seen to seen + 1\n\
               end if\n\
             end if\n\
           end repeat\n\
         end try\n\
         set AppleScript's text item delimiters to linefeed\n\
         return out as text\n\
         end tell"
    );
    run_osascript(&script)
}

#[cfg(target_os = "macos")]
fn click_ui_button(app_id: &str, button_name: &str) -> Result<String, String> {
    let _ = focus_app(app_id);
    let proc_sel = resolve_process_selector(app_id);
    let btn = escape_as(button_name);
    let script = format!(
        "tell application \"System Events\"\n\
         set p to {proc_sel}\n\
         set w to front window of p\n\
         try\n\
           click button \"{btn}\" of w\n\
           return \"Clicked button '{btn}'\"\n\
         on error\n\
           repeat with el in entire contents of w\n\
             try\n\
               if (role of el is in {{\"AXButton\", \"AXMenuButton\", \"AXCheckBox\"}}) and ((name of el is \"{btn}\") or (description of el is \"{btn}\")) then\n\
                 click el\n\
                 return \"Clicked UI element '{btn}'\"\n\
               end if\n\
             end try\n\
           end repeat\n\
           error \"Button '{btn}' not found in front window\"\n\
         end try\n\
         end tell"
    );
    run_osascript(&script)
}

#[cfg(target_os = "macos")]
fn trigger_menu_path(app_id: &str, menu_path: &str) -> Result<String, String> {
    let parts: Vec<String> = menu_path
        .split('>')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() < 2 {
        return Err("Menu path must have at least 2 segments separated by '>' (e.g. 'File > Save')".into());
    }
    let _ = focus_app(app_id);
    let proc_sel = resolve_process_selector(app_id);
    let top = escape_as(&parts[0]);
    let script = if parts.len() == 2 {
        let item = escape_as(&parts[1]);
        format!(
            "tell application \"System Events\"\n\
             set p to {proc_sel}\n\
             click menu item \"{item}\" of menu 1 of menu bar item \"{top}\" of menu bar 1 of p\n\
             return \"Triggered menu: {top} > {item}\"\n\
             end tell"
        )
    } else {
        let sub = escape_as(&parts[1]);
        let leaf = escape_as(&parts[2]);
        format!(
            "tell application \"System Events\"\n\
             set p to {proc_sel}\n\
             click menu item \"{leaf}\" of menu 1 of menu item \"{sub}\" of menu 1 of menu bar item \"{top}\" of menu bar 1 of p\n\
             return \"Triggered menu: {top} > {sub} > {leaf}\"\n\
             end tell"
        )
    };
    run_osascript(&script)
}

#[cfg(target_os = "macos")]
fn type_into_app(app_id: &str, text: &str) -> Result<String, String> {
    let _ = focus_app(app_id);
    let escaped = escape_as(text);
    let script = format!(
        "tell application \"System Events\" to keystroke \"{escaped}\"\n\
         return \"Typed text into {app_id}\""
    );
    run_osascript(&script)
}

#[cfg(target_os = "macos")]
fn press_shortcut(app_id: &str, combo: &str) -> Result<String, String> {
    let (expr, mods) = parse_shortcut_spec(combo)?;
    let _ = focus_app(app_id);
    std::thread::sleep(std::time::Duration::from_millis(150));
    let using_clause = if mods.is_empty() {
        String::new()
    } else {
        format!(" using {{{}}}", mods.join(", "))
    };
    let script = format!(
        "tell application \"System Events\" to {expr}{using_clause}\n\
         return \"Sent shortcut '{combo}' to {app_id}\""
    );
    run_osascript(&script)
}

#[cfg(target_os = "macos")]
fn read_browser_active_tab(app_id: &str) -> Result<String, String> {
    let low = app_id.to_ascii_lowercase();
    let id = escape_as(app_id);
    let script = if low.contains("safari") {
        format!(
            "tell application id \"{id}\" to set t to current tab of front window\n\
             tell application id \"{id}\" to return (name of t) & \" — \" & (URL of t)"
        )
    } else if low.contains("chrome") || low.contains("brave") || low.contains("arc") {
        format!(
            "tell application id \"{id}\" to set t to active tab of front window\n\
             tell application id \"{id}\" to return (title of t) & \" — \" & (URL of t)"
        )
    } else {
        return Err(format!(
            "active_tab is only supported for Chrome/Safari/Brave/Arc (got '{app_id}')"
        ));
    };
    run_osascript(&script)
}

#[cfg(target_os = "macos")]
fn eval_browser_js(app_id: &str, js: &str) -> Result<String, String> {
    if !is_supported_browser(app_id) {
        return Err(format!(
            "In-page JS actions are supported on Chrome/Safari/Brave/Arc (got '{app_id}')"
        ));
    }
    let id = escape_as(app_id);
    let low = app_id.to_ascii_lowercase();
    let exec_line = if low.contains("safari") {
        format!("tell application id \"{id}\" to do JavaScript (item 1 of argv) in current tab of front window")
    } else {
        format!("tell application id \"{id}\" to execute active tab of front window javascript (item 1 of argv)")
    };

    let out = Command::new("osascript")
        .args(["-e", "on run argv", "-e", &exec_line, "-e", "end run", "--", js])
        .output()
        .map_err(|e| format!("failed to run osascript: {e}"))?;

    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        if stderr.contains("JavaScript through AppleScript is turned off")
            || stderr.contains("Allow JavaScript from Apple Events")
        {
            return Err(
                "Browser blocked AppleScript JS. Enable once in menu: Chrome -> View -> Developer -> Allow JavaScript from Apple Events (Safari: Develop -> Allow JavaScript from Apple Events)."
                    .to_string(),
            );
        }
        return Err(if stderr.is_empty() {
            format!("osascript exited with {}", out.status)
        } else {
            stderr
        });
    }
    Ok(stdout)
}

#[cfg(target_os = "macos")]
fn read_browser_page_dom(app_id: &str) -> Result<String, String> {
    let js = r#"(() => {
      const seen = new Set();
      const buttons = [];
      const inputs = [];
      const isVisible = (el) => {
        const r = el.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
      };
      document.querySelectorAll('button,[role="button"],input[type="submit"],a').forEach((el) => {
        if (buttons.length >= 40 || !isVisible(el)) return;
        const label = (el.getAttribute('aria-label') || el.innerText || el.value || el.title || '').replace(/\s+/g, ' ').trim().slice(0, 70);
        if (!label) return;
        const key = el.tagName + ':' + label.toLowerCase();
        if (seen.has(key)) return;
        seen.add(key);
        const id = el.id ? '#' + el.id : '';
        buttons.push(`${el.tagName.toLowerCase()}${id}: ${label}`);
      });
      document.querySelectorAll('input:not([type="hidden"]):not([type="submit"]),textarea,select').forEach((el) => {
        if (inputs.length >= 15 || !isVisible(el)) return;
        const label = (el.getAttribute('aria-label') || el.placeholder || el.name || el.id || el.type || '').trim().slice(0, 60);
        const id = el.id ? '#' + el.id : (el.name ? `[name="${el.name}"]` : el.tagName.toLowerCase());
        inputs.push(`${id}: ${label}`);
      });
      const webmcp = [];
      document.querySelectorAll('[toolname]').forEach((el) => {
        if (webmcp.length >= 20) return;
        const fields = Array.from(el.querySelectorAll('input[name],select[name],textarea[name]'))
          .map(f => f.name)
          .slice(0, 12);
        webmcp.push({
          name: el.getAttribute('toolname'),
          description: (el.getAttribute('tooldescription') || '').slice(0, 160),
          tag: el.tagName.toLowerCase(),
          fields
        });
      });
      const hasModelContext = (typeof navigator !== 'undefined' && 'modelContext' in navigator) || ('modelContext' in document);
      const out = {
        title: document.title,
        url: location.href,
        buttons,
        inputs,
        text: (document.body ? document.body.innerText : '').replace(/\s+/g, ' ').trim().slice(0, 1400)
      };
      if (webmcp.length > 0 || hasModelContext) {
        out.webmcp = { api_present: hasModelContext, declarative_tools: webmcp };
      }
      return JSON.stringify(out);
    })()"#;
    eval_browser_js(app_id, js)
}

#[cfg(target_os = "macos")]
fn click_browser_page(app_id: &str, selector_or_text: &str) -> Result<String, String> {
    let esc = escape_json_str(selector_or_text);
    let js = format!(
        r#"(() => {{
          const q = "{esc}";
          let el = null;
          try {{ el = document.querySelector(q); }} catch(_) {{}}
          if (!el) {{
            const list = Array.from(document.querySelectorAll('button,[role="button"],a,input[type="submit"]'));
            el = list.find(e => {{
              const r = e.getBoundingClientRect();
              if (r.width === 0 || r.height === 0) return false;
              const txt = (e.getAttribute('aria-label') || e.innerText || e.value || e.title || '').trim().toLowerCase();
              return txt.includes(q.toLowerCase());
            }});
          }}
          if (!el) return "NOT_FOUND: " + q;
          el.click();
          return "CLICKED: " + (el.getAttribute('aria-label') || el.innerText || el.tagName).trim().slice(0, 80);
        }})()"#
    );
    eval_browser_js(app_id, &js)
}

#[cfg(target_os = "macos")]
fn fill_browser_page(app_id: &str, selector: &str, value: &str) -> Result<String, String> {
    let esc_sel = escape_json_str(selector);
    let esc_val = escape_json_str(value);
    let js = format!(
        r#"(() => {{
          const el = document.querySelector("{esc_sel}");
          if (!el) return "NOT_FOUND: {esc_sel}";
          el.focus();
          el.value = "{esc_val}";
          el.dispatchEvent(new Event('input', {{ bubbles: true }}));
          el.dispatchEvent(new Event('change', {{ bubbles: true }}));
          return "FILLED: {esc_sel}";
        }})()"#
    );
    eval_browser_js(app_id, &js)
}

#[cfg(target_os = "macos")]
fn focus_app(app_id: &str) -> Result<String, String> {
    let out = Command::new("open")
        .args(["-b", app_id])
        .output()
        .map_err(|e| format!("failed to focus {app_id}: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("could not focus '{app_id}': {err}"));
    }
    Ok(format!("Focused application '{app_id}'."))
}

#[cfg(target_os = "macos")]
fn open_in_app(app_id: &str, target: &str) -> Result<String, String> {
    let out = Command::new("open")
        .args(["-b", app_id, target])
        .output()
        .map_err(|e| format!("failed opening '{target}' in {app_id}: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("open failed: {err}"));
    }
    Ok(format!("Opened '{target}' in '{app_id}'."))
}

#[cfg(target_os = "macos")]
fn quit_app(app_id: &str) -> Result<String, String> {
    let id = escape_as(app_id);
    let _ = run_osascript(&format!("tell application id \"{id}\" to quit"))?;
    Ok(format!("Sent quit signal to '{app_id}'."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_app_driver_safety_tiers_and_shortcuts() {
        let drv = AppDriver;
        assert!(drv.can_handle("app://com.google.Chrome"));

        for read_act in ["info", "windows", "menus", "ui_tree", "active_tab", "read_page"] {
            let req = ActionRequest {
                uri: "app://com.google.Chrome".into(),
                action: read_act.into(),
                payload: String::new(),
            };
            assert_eq!(drv.classify_safety(&req), SafetyTier::Read);
        }

        for mut_act in [
            "focus",
            "click",
            "menu",
            "type",
            "shortcut",
            "open_url",
            "click_page",
            "fill_page",
            "eval_js",
        ] {
            let req = ActionRequest {
                uri: "app://com.google.Chrome".into(),
                action: mut_act.into(),
                payload: String::new(),
            };
            assert_eq!(drv.classify_safety(&req), SafetyTier::Mutate);
        }

        let quit_req = ActionRequest {
            uri: "app://com.google.Chrome".into(),
            action: "quit".into(),
            payload: String::new(),
        };
        assert_eq!(drv.classify_safety(&quit_req), SafetyTier::Destructive);

        let (expr, mods) = parse_shortcut_spec("cmd+shift+p").unwrap();
        assert_eq!(expr, "keystroke \"p\"");
        assert_eq!(mods, vec!["command down", "shift down"]);
    }
}

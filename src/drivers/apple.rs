#[cfg(target_os = "macos")]
use std::process::Command;

#[cfg(target_os = "macos")]
use crate::drivers::truncate;
use crate::drivers::{ActionRequest, ActionResult, SafetyTier, TargetDriver, TargetIntrospection};

/// Native macOS personal-apps driver (`apple://calendar`, `apple://reminders`, `apple://notes`,
/// `apple://finder`, `apple://mail`) using safe argv-parameterized `osascript` (zero dependencies).
pub struct AppleDriver;

impl TargetDriver for AppleDriver {
    fn name(&self) -> &'static str {
        "apple"
    }

    fn can_handle(&self, uri: &str) -> bool {
        uri.starts_with("apple://")
    }

    fn introspect(&self, uri: &str) -> Result<TargetIntrospection, String> {
        #[cfg(not(target_os = "macos"))]
        {
            let _ = uri;
            return Err("apple:// driver is only available on macOS.".to_string());
        }

        #[cfg(target_os = "macos")]
        {
            let target = parse_apple_target(uri);
            match target.as_str() {
                "calendar" => {
                    let details = run_calendar_today()?;
                    Ok(TargetIntrospection {
                        uri: uri.to_string(),
                        driver: self.name(),
                        summary: "Apple Calendar (today's events)".into(),
                        capabilities: vec![
                            "today | upcoming [days] | list (read)".into(),
                            "add <title | YYYY-MM-DD HH:MM | mins> (mutate)".into(),
                        ],
                        details: truncate(&details, 2800),
                    })
                }
                "reminders" => {
                    let details = run_reminders_list()?;
                    Ok(TargetIntrospection {
                        uri: uri.to_string(),
                        driver: self.name(),
                        summary: "Apple Reminders (incomplete tasks)".into(),
                        capabilities: vec![
                            "list (read)".into(),
                            "add <title [| list_name]> | complete <title> (mutate)".into(),
                        ],
                        details: truncate(&details, 2800),
                    })
                }
                "notes" => {
                    let details = run_notes_list()?;
                    Ok(TargetIntrospection {
                        uri: uri.to_string(),
                        driver: self.name(),
                        summary: "Apple Notes (recent notes)".into(),
                        capabilities: vec![
                            "list | search <query> | read <title> (read)".into(),
                            "create <title | body> (mutate)".into(),
                        ],
                        details: truncate(&details, 2800),
                    })
                }
                "finder" => {
                    let details = run_finder_selection()?;
                    Ok(TargetIntrospection {
                        uri: uri.to_string(),
                        driver: self.name(),
                        summary: "macOS Finder (active window & selection)".into(),
                        capabilities: vec![
                            "selection (read)".into(),
                            "open <path> | reveal <path> (mutate)".into(),
                        ],
                        details: truncate(&details, 2800),
                    })
                }
                "mail" => {
                    let details = run_mail_inbox(10)?;
                    Ok(TargetIntrospection {
                        uri: uri.to_string(),
                        driver: self.name(),
                        summary: "Apple Mail (inbox summary)".into(),
                        capabilities: vec!["unread | inbox [limit] (read)".into()],
                        details: truncate(&details, 2800),
                    })
                }
                _ => Ok(TargetIntrospection {
                    uri: uri.to_string(),
                    driver: self.name(),
                    summary: "macOS Personal Apps hub".into(),
                    capabilities: vec![
                        "apple://calendar -> today | upcoming [days] | add".into(),
                        "apple://reminders -> list | add | complete".into(),
                        "apple://notes -> list | search | read | create".into(),
                        "apple://finder -> selection | open | reveal".into(),
                        "apple://mail -> unread | inbox".into(),
                    ],
                    details: "Pick a specific sub-URI like `apple://calendar`, `apple://reminders`, `apple://notes`, `apple://finder`, or `apple://mail`.".into(),
                }),
            }
        }
    }

    fn classify_safety(&self, req: &ActionRequest) -> SafetyTier {
        classify_apple_action(&req.action)
    }

    fn act(&self, req: &ActionRequest) -> Result<ActionResult, String> {
        #[cfg(not(target_os = "macos"))]
        {
            let _ = req;
            return Err("apple:// driver is only available on macOS.".to_string());
        }

        #[cfg(target_os = "macos")]
        {
            let target = parse_apple_target(&req.uri);
            let action = req.action.trim().to_ascii_lowercase();
            let tier = classify_apple_action(&action);
            let payload = req.payload.trim();

            let output = match (target.as_str(), action.as_str()) {
                ("calendar", "today" | "list") => run_calendar_today()?,
                ("calendar", "upcoming") => {
                    let days: usize = payload.parse().unwrap_or(7).clamp(1, 30);
                    run_calendar_upcoming(days)?
                }
                ("calendar", "add" | "create") => run_calendar_add(payload)?,

                ("reminders", "list") => run_reminders_list()?,
                ("reminders", "add" | "create") => run_reminders_add(payload)?,
                ("reminders", "complete") => run_reminders_complete(payload)?,

                ("notes", "list") => run_notes_list()?,
                ("notes", "search") => run_notes_search(payload)?,
                ("notes", "read") => run_notes_read(payload)?,
                ("notes", "create" | "add") => run_notes_create(payload)?,

                ("finder", "selection" | "list") => run_finder_selection()?,
                ("finder", "open") => {
                    if payload.is_empty() {
                        return Err("finder open requires a path payload".into());
                    }
                    let out = Command::new("open")
                        .arg(payload)
                        .output()
                        .map_err(|e| format!("open failed: {e}"))?;
                    if !out.status.success() {
                        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
                    }
                    format!("Opened {payload}")
                }
                ("finder", "reveal") => {
                    if payload.is_empty() {
                        return Err("finder reveal requires a path payload".into());
                    }
                    let out = Command::new("open")
                        .args(["-R", payload])
                        .output()
                        .map_err(|e| format!("open -R failed: {e}"))?;
                    if !out.status.success() {
                        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
                    }
                    format!("Revealed {payload} in Finder")
                }

                ("mail", "unread") => run_mail_unread()?,
                ("mail", "inbox" | "list") => {
                    let n: usize = payload.parse().unwrap_or(10).clamp(1, 30);
                    run_mail_inbox(n)?
                }
                _ => {
                    return Err(format!(
                        "Unsupported action '{action}' on apple://{target}. Try calendar (today/upcoming/add), reminders (list/add/complete), notes (list/search/read/create), finder (selection/open/reveal), or mail (unread/inbox)."
                    ));
                }
            };

            Ok(ActionResult {
                ok: true,
                tier,
                output: truncate(&output, 4000),
            })
        }
    }
}

pub fn parse_apple_target(uri: &str) -> String {
    uri.strip_prefix("apple://")
        .unwrap_or("")
        .trim_matches('/')
        .split('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

pub fn classify_apple_action(action: &str) -> SafetyTier {
    match action.trim().to_ascii_lowercase().as_str() {
        "list" | "today" | "upcoming" | "search" | "read" | "selection" | "unread" | "inbox"
        | "folders" => SafetyTier::Read,
        "delete" | "remove" | "send" => SafetyTier::Destructive,
        _ => SafetyTier::Mutate,
    }
}

#[cfg(target_os = "macos")]
fn run_applescript(script: &str, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("osascript");
    cmd.arg("-e").arg(script);
    if !args.is_empty() {
        cmd.arg("--");
        for a in args {
            cmd.arg(a);
        }
    }
    let out = cmd
        .output()
        .map_err(|e| format!("failed invoking osascript: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !out.status.success() {
        return Err(if stderr.is_empty() {
            format!("osascript exited with {}", out.status)
        } else {
            stderr
        });
    }
    Ok(if stdout.is_empty() {
        "(none)".to_string()
    } else {
        stdout
    })
}

#[cfg(target_os = "macos")]
fn run_calendar_today() -> Result<String, String> {
    run_calendar_upcoming(1)
}

#[cfg(target_os = "macos")]
fn run_calendar_upcoming(days: usize) -> Result<String, String> {
    let script = r#"
on run argv
    set numDays to (item 1 of argv) as integer
    set startDate to (current date)
    set hours of startDate to 0
    set minutes of startDate to 0
    set seconds of startDate to 0
    set endDate to startDate + (numDays * days)
    set outLines to {}
    tell application "Calendar"
        repeat with c in calendars
            set calName to name of c
            set evs to (every event of c whose start date >= startDate and start date < endDate)
            repeat with e in evs
                set end of outLines to (start date of e as string) & " | " & (summary of e) & " [" & calName & "]"
            end repeat
        end repeat
    end tell
    if (count of outLines) is 0 then
        return "(no calendar events in window)"
    end if
    set AppleScript's text item delimiters to linefeed
    return outLines as text
end run
"#;
    run_applescript(script, &[&days.to_string()])
}

#[cfg(target_os = "macos")]
fn run_calendar_add(payload: &str) -> Result<String, String> {
    let parts: Vec<&str> = payload.split('|').map(str::trim).collect();
    if parts.len() < 2 || parts[0].is_empty() || parts[1].is_empty() {
        return Err("calendar add payload: `<title> | <YYYY-MM-DD HH:MM> [| <duration_mins>]`".into());
    }
    let title = parts[0];
    let dt = parts[1];
    let mins: usize = parts
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(30)
        .clamp(5, 480);

    let script = r#"
on run argv
    set evTitle to item 1 of argv
    set dtStr to item 2 of argv
    set durMins to (item 3 of argv) as integer
    set startD to date dtStr
    set endD to startD + (durMins * minutes)
    tell application "Calendar"
        set targetCal to first calendar whose writable is true
        tell targetCal
            make new event at end with properties {summary:evTitle, start date:startD, end date:endD}
        end tell
        return "Created event '" & evTitle & "' in calendar '" & (name of targetCal) & "' at " & (startD as string)
    end tell
end run
"#;
    run_applescript(script, &[title, dt, &mins.to_string()])
}

#[cfg(target_os = "macos")]
fn run_reminders_list() -> Result<String, String> {
    let script = r#"
tell application "Reminders"
    set outLines to {}
    set maxItems to 25
    repeat with l in lists
        set listName to name of l
        set rems to (reminders of l whose completed is false)
        repeat with r in rems
            if (count of outLines) >= maxItems then exit repeat
            set end of outLines to "[" & listName & "] " & (name of r)
        end repeat
        if (count of outLines) >= maxItems then exit repeat
    end repeat
    if (count of outLines) is 0 then return "(no open reminders)"
    set AppleScript's text item delimiters to linefeed
    return outLines as text
end tell
"#;
    run_applescript(script, &[])
}

#[cfg(target_os = "macos")]
fn run_reminders_add(payload: &str) -> Result<String, String> {
    let (title, list_name) = match payload.split_once('|') {
        Some((t, l)) => (t.trim(), l.trim()),
        None => (payload.trim(), ""),
    };
    if title.is_empty() {
        return Err("reminders add payload: `<title> [| <list_name>]`".into());
    }
    let script = r#"
on run argv
    set remTitle to item 1 of argv
    set listName to item 2 of argv
    tell application "Reminders"
        if listName is "" then
            set targetList to default list
        else
            set targetList to list listName
        end if
        tell targetList
            make new reminder with properties {name:remTitle}
        end tell
        return "Added reminder '" & remTitle & "' to '" & (name of targetList) & "'"
    end tell
end run
"#;
    run_applescript(script, &[title, list_name])
}

#[cfg(target_os = "macos")]
fn run_reminders_complete(title: &str) -> Result<String, String> {
    if title.is_empty() {
        return Err("reminders complete requires the reminder title".into());
    }
    let script = r#"
on run argv
    set targetTitle to item 1 of argv
    tell application "Reminders"
        repeat with l in lists
            set matches to (reminders of l whose completed is false and name is targetTitle)
            if (count of matches) > 0 then
                set completed of (item 1 of matches) to true
                return "Completed reminder '" & targetTitle & "'"
            end if
        end repeat
    end tell
    return "No open reminder matching '" & targetTitle & "'"
end run
"#;
    run_applescript(script, &[title])
}

#[cfg(target_os = "macos")]
fn run_notes_list() -> Result<String, String> {
    let script = r#"
tell application "Notes"
    set outLines to {}
    set allNotes to notes
    set lim to count of allNotes
    if lim > 20 then set lim to 20
    repeat with i from 1 to lim
        set n to item i of allNotes
        set end of outLines to (name of n)
    end repeat
    if (count of outLines) is 0 then return "(no notes)"
    set AppleScript's text item delimiters to linefeed
    return outLines as text
end tell
"#;
    run_applescript(script, &[])
}

#[cfg(target_os = "macos")]
fn run_notes_search(query: &str) -> Result<String, String> {
    if query.is_empty() {
        return Err("notes search requires a query".into());
    }
    let script = r#"
on run argv
    set q to item 1 of argv
    tell application "Notes"
        set outLines to {}
        repeat with n in notes
            if (name of n) contains q or (plaintext of n) contains q then
                set end of outLines to (name of n)
                if (count of outLines) >= 15 then exit repeat
            end if
        end repeat
        if (count of outLines) is 0 then return "(no notes matching query)"
        set AppleScript's text item delimiters to linefeed
        return outLines as text
    end tell
end run
"#;
    run_applescript(script, &[query])
}

#[cfg(target_os = "macos")]
fn run_notes_read(title: &str) -> Result<String, String> {
    if title.is_empty() {
        return Err("notes read requires a note title".into());
    }
    let script = r#"
on run argv
    set targetTitle to item 1 of argv
    tell application "Notes"
        repeat with n in notes
            if (name of n) contains targetTitle then
                return (name of n) & linefeed & "---" & linefeed & (plaintext of n)
            end if
        end repeat
    end tell
    return "Note not found: " & targetTitle
end run
"#;
    run_applescript(script, &[title])
}

#[cfg(target_os = "macos")]
fn run_notes_create(payload: &str) -> Result<String, String> {
    let (title, body) = match payload.split_once('|') {
        Some((t, b)) => (t.trim(), b.trim()),
        None => (payload.trim(), payload.trim()),
    };
    if title.is_empty() {
        return Err("notes create payload: `<title> | <body>`".into());
    }
    let html_body = format!("<h1>{}</h1><p>{}</p>", title, body);
    let script = r#"
on run argv
    set noteTitle to item 1 of argv
    set noteHtml to item 2 of argv
    tell application "Notes"
        make new note with properties {body:noteHtml}
        return "Created Apple Note '" & noteTitle & "'"
    end tell
end run
"#;
    run_applescript(script, &[title, &html_body])
}

#[cfg(target_os = "macos")]
fn run_finder_selection() -> Result<String, String> {
    let script = r#"
tell application "Finder"
    set outLines to {}
    if (count of Finder windows) > 0 then
        set end of outLines to "Front folder: " & (POSIX path of (target of front Finder window as alias))
    else
        set end of outLines to "Front folder: (no open Finder window)"
    end if
    set sel to selection
    if (count of sel) > 0 then
        set end of outLines to "Selected:"
        repeat with itemRef in sel
            set end of outLines to "  " & (POSIX path of (itemRef as alias))
        end repeat
    else
        set end of outLines to "Selected: (none)"
    end if
    set AppleScript's text item delimiters to linefeed
    return outLines as text
end tell
"#;
    run_applescript(script, &[])
}

#[cfg(target_os = "macos")]
fn run_mail_unread() -> Result<String, String> {
    let script = r#"
tell application "Mail"
    return "Unread inbox messages: " & (unread count of inbox as string)
end tell
"#;
    run_applescript(script, &[])
}

#[cfg(target_os = "macos")]
fn run_mail_inbox(limit: usize) -> Result<String, String> {
    let script = r#"
on run argv
    set lim to (item 1 of argv) as integer
    tell application "Mail"
        set msgs to messages of inbox
        set c to count of msgs
        if c < lim then set lim to c
        set outLines to {"Unread: " & (unread count of inbox as string)}
        repeat with i from 1 to lim
            set m to item i of msgs
            set end of outLines to (sender of m) & " | " & (subject of m)
        end repeat
        set AppleScript's text item delimiters to linefeed
        return outLines as text
    end tell
end run
"#;
    run_applescript(script, &[&limit.to_string()])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_apple_uris_and_classifies_safety() {
        assert_eq!(parse_apple_target("apple://calendar"), "calendar");
        assert_eq!(parse_apple_target("apple://Reminders/Work"), "reminders");
        assert_eq!(parse_apple_target("apple://notes"), "notes");
        assert_eq!(parse_apple_target("apple://finder"), "finder");

        assert_eq!(classify_apple_action("today"), SafetyTier::Read);
        assert_eq!(classify_apple_action("selection"), SafetyTier::Read);
        assert_eq!(classify_apple_action("add"), SafetyTier::Mutate);
        assert_eq!(classify_apple_action("create"), SafetyTier::Mutate);
        assert_eq!(classify_apple_action("delete"), SafetyTier::Destructive);
        assert_eq!(classify_apple_action("send"), SafetyTier::Destructive);
    }
}

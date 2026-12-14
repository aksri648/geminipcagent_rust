pub mod context;
pub mod core_tools;
pub mod files_ext;
pub mod git;
pub mod jobs;
pub mod obsidian;
pub mod power_sys;
pub mod productivity;
pub mod uia;
pub mod window_ext;

use crate::browser;
use crate::capabilities;
use crate::config;
use crate::mcp_bridge;
use crate::security;
use crate::tool_registry::{RiskTier, ToolRegistry};
use serde_json::{Map, Value, json};
use std::path::Path;

fn tool_description(name: &str) -> &'static str {
    match name {
        "run_command" => "Execute a shell command (bash/sh on Linux, PowerShell/cmd on Windows) with soft timeout background fallback.",
        "get_system_info" => "Get host OS, CPU, RAM, disk, session, and process summary.",
        "list_processes" => "List running processes sorted by memory usage with optional name filter.",
        "kill_process" => "Terminate a process tree by PID.",
        "open_application" => "Launch an application or file/URL via OS opener.",
        "read_file" => "Read a text file with optional line ranges, encoding, and mtime caching.",
        "write_file" => "Atomically write or append text to a file.",
        "list_directory" => "List files and directories with optional recursion and glob pattern.",
        "search_files" => "Search filenames or text contents under a root directory.",
        "delete_path" => "Delete a file or directory (recursive=true for directories).",
        "move_path" => "Move or rename a file or directory.",
        "take_screenshot" => "Capture a screenshot (monitor, window, region, optional coordinate grid, PNG/JPEG).",
        "get_screen_info" => "Get primary screen resolution and cursor coordinates.",
        "mouse_move" => "Move mouse cursor to coordinates.",
        "mouse_click" => "Click mouse button at current or specified coordinates.",
        "mouse_drag" => "Drag mouse from start coordinates to end coordinates.",
        "mouse_scroll" => "Scroll mouse wheel at current or specified coordinates.",
        "type_text" => "Type text via clipboard paste or direct keyboard input.",
        "press_key" => "Press a key or hotkey combination (e.g. ctrl+c, enter).",
        "clipboard" => "Read or write text clipboard contents.",
        "list_windows" => "List open desktop windows (filtered by allowed_apps in app/combined scope).",
        "focus_window" => "Bring a matching window to the foreground.",
        "close_window" => "Close a matching window.",
        "edit_file" => "Patch a text file replacing old_text with new_text preserving newlines.",
        "write_template_file" => "Write a file rendering strict allowlisted {{GPA_*}} placeholders.",
        "read_image" => "Read a local image file (PNG/JPEG/WebP/BMP/GIF, max 15 MiB).",
        "start_job" => "Start a background shell job tracked by ProcessSupervisor.",
        "get_job_output" => "Read status and tail output for a background job.",
        "list_jobs" => "List recent background jobs.",
        "stop_job" => "Cancel/kill a running background job.",
        "notify_user" => "Send a desktop notification or ntfy push notification.",
        "memory_read" => "Read persistent memory.md notes.",
        "memory_write" => "Append or overwrite persistent memory.md (blocks secrets).",
        "clipboard_history" => "Read recent clipboard history entries.",
        "clipboard_image" => "Capture image data currently stored in the clipboard.",
        "inspect_ui" => "Inspect Windows UI Automation element tree (Windows-only).",
        "click_element" => "Click a Windows UI Automation element by name/control type (Windows-only).",
        "wait_for_window" => "Wait up to timeout seconds for a matching window to appear.",
        "sleep_seconds" => "Sleep between 0.1 and 30.0 seconds.",
        "resize_move_window" => "Resize and move a matching desktop window.",
        "set_window_state" => "Minimize, maximize, restore, or snap_left/snap_right a window.",
        "prevent_sleep" => "Prevent or allow system sleep/idle.",
        "get_battery_info" => "Read battery level and AC power status.",
        "set_volume" => "Adjust system audio volume (up, down, mute).",
        "lock_screen" => "Lock the active desktop session.",
        "browser_open" => "Open a URL in Chrome/Chromium routed through the SSRF-hardened egress proxy.",
        "browser_click" => "Click a CSS selector in the active browser page.",
        "browser_type" => "Type text into a CSS selector in the active browser page.",
        "browser_read" => "Read inner text from the active browser page.",
        "browser_screenshot" => "Capture a screenshot of the active browser page.",
        "browser_close" => "Close the active browser session and stop its egress proxy.",
        "git_status" => "Run git status --short --branch in a repository.",
        "git_diff" => "Run git diff in a repository.",
        "git_branch" => "List, create, or checkout git branches.",
        "git_commit" => "Commit staged changes (optionally git add -A first).",
        "obsidian_list" => "List Markdown notes in the configured Obsidian vault.",
        "obsidian_search" => "Search Obsidian vault filenames and note contents.",
        "obsidian_read" => "Read a Markdown note inside the Obsidian vault.",
        "obsidian_write" => "Write/append/create a Markdown note inside the Obsidian vault.",
        "agent_bootstrap" => "Load AGENT_RULES.md, memory.md summary, runtime capabilities, and prompt catalog metadata.",
        "prompt_list" => "List saved reusable prompts (metadata only).",
        "prompt_get" => "Fetch full text of a saved prompt by ID.",
        _ => "Built-in Gemini PC Agent tool.",
    }
}

fn tool_input_schema(name: &str) -> Value {
    match name {
        "run_command" => json!({"type":"object","properties":{"command":{"type":"string"},"shell":{"type":"string","enum":["","powershell","cmd","bash","sh"]},"timeout":{"type":"integer","default":120},"cwd":{"type":"string"}},"required":["command"]}),
        "get_system_info" | "get_screen_info" | "list_jobs" | "memory_read" | "clipboard_image" | "get_battery_info" | "lock_screen" | "browser_close" => json!({"type":"object","properties":{}}),
        "list_processes" | "list_windows" => json!({"type":"object","properties":{"name_filter":{"type":"string"},"title_filter":{"type":"string"}}}),
        "kill_process" => json!({"type":"object","properties":{"pid":{"type":"integer"},"force":{"type":"boolean","default":true}},"required":["pid"]}),
        "open_application" => json!({"type":"object","properties":{"target":{"type":"string"},"arguments":{"type":"string"}},"required":["target"]}),
        "read_file" => json!({"type":"object","properties":{"path":{"type":"string"},"max_bytes":{"type":"integer","default":200000},"encoding":{"type":"string","default":"utf-8"},"start_line":{"type":"integer"},"end_line":{"type":"integer"}},"required":["path"]}),
        "write_file" => json!({"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"},"append":{"type":"boolean","default":false},"make_parents":{"type":"boolean","default":true},"encoding":{"type":"string","default":"utf-8"}},"required":["path","content"]}),
        "edit_file" => json!({"type":"object","properties":{"path":{"type":"string"},"old_text":{"type":"string"},"new_text":{"type":"string"},"replace_all":{"type":"boolean","default":false},"encoding":{"type":"string","default":"utf-8"}},"required":["path","old_text","new_text"]}),
        "write_template_file" => json!({"type":"object","properties":{"path":{"type":"string"},"template":{"type":"string"},"append":{"type":"boolean","default":false},"make_parents":{"type":"boolean","default":true},"strict":{"type":"boolean","default":true},"encoding":{"type":"string","default":"utf-8"}},"required":["path","template"]}),
        "read_image" => json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}),
        "list_directory" => json!({"type":"object","properties":{"path":{"type":"string"},"recursive":{"type":"boolean","default":false},"pattern":{"type":"string","default":"*"},"limit":{"type":"integer","default":500}},"required":["path"]}),
        "search_files" => json!({"type":"object","properties":{"query":{"type":"string"},"root":{"type":"string","default":"."},"max_results":{"type":"integer","default":100},"search_content":{"type":"boolean","default":false}},"required":["query"]}),
        "delete_path" => json!({"type":"object","properties":{"path":{"type":"string"},"recursive":{"type":"boolean","default":false}},"required":["path"]}),
        "move_path" => json!({"type":"object","properties":{"source":{"type":"string"},"destination":{"type":"string"},"overwrite":{"type":"boolean","default":false}},"required":["source","destination"]}),
        "take_screenshot" => json!({"type":"object","properties":{"monitor":{"type":"integer"},"window_title":{"type":"string"},"region":{"type":"string"},"grid":{"type":"boolean","default":false},"img_format":{"type":"string","enum":["png","jpeg"],"default":"png"},"quality":{"type":"integer","default":80},"max_width":{"type":"integer","default":0}}}),
        "mouse_move" => json!({"type":"object","properties":{"x":{"type":"integer"},"y":{"type":"integer"},"duration":{"type":"number","default":0.25}},"required":["x","y"]}),
        "mouse_click" => json!({"type":"object","properties":{"x":{"type":"integer"},"y":{"type":"integer"},"button":{"type":"string","enum":["left","right","middle"],"default":"left"},"clicks":{"type":"integer","default":1},"double":{"type":"boolean","default":false}}}),
        "mouse_drag" => json!({"type":"object","properties":{"start_x":{"type":"integer"},"start_y":{"type":"integer"},"end_x":{"type":"integer"},"end_y":{"type":"integer"},"button":{"type":"string","enum":["left","right","middle"],"default":"left"},"duration":{"type":"number","default":0.6}},"required":["start_x","start_y","end_x","end_y"]}),
        "mouse_scroll" => json!({"type":"object","properties":{"clicks":{"type":"integer"},"x":{"type":"integer"},"y":{"type":"integer"}},"required":["clicks"]}),
        "type_text" => json!({"type":"object","properties":{"text":{"type":"string"},"use_clipboard":{"type":"boolean","default":true},"press_enter":{"type":"boolean","default":false}},"required":["text"]}),
        "press_key" => json!({"type":"object","properties":{"key":{"type":"string"}},"required":["key"]}),
        "clipboard" => json!({"type":"object","properties":{"action":{"type":"string","enum":["get","set"]},"text":{"type":"string"}},"required":["action"]}),
        "clipboard_history" => json!({"type":"object","properties":{"limit":{"type":"integer","default":15}}}),
        "focus_window" | "close_window" => json!({"type":"object","properties":{"title_filter":{"type":"string"}},"required":["title_filter"]}),
        "wait_for_window" => json!({"type":"object","properties":{"title_filter":{"type":"string"},"timeout":{"type":"integer","default":15}},"required":["title_filter"]}),
        "sleep_seconds" => json!({"type":"object","properties":{"seconds":{"type":"number","default":1.0}}}),
        "resize_move_window" => json!({"type":"object","properties":{"title_filter":{"type":"string"},"x":{"type":"integer"},"y":{"type":"integer"},"width":{"type":"integer"},"height":{"type":"integer"}},"required":["title_filter"]}),
        "set_window_state" => json!({"type":"object","properties":{"title_filter":{"type":"string"},"state":{"type":"string","enum":["minimize","maximize","restore","snap_left","snap_right"]}},"required":["title_filter","state"]}),
        "start_job" => json!({"type":"object","properties":{"command":{"type":"string"},"shell":{"type":"string"},"cwd":{"type":"string"},"label":{"type":"string"},"timeout":{"type":"integer","default":900}},"required":["command"]}),
        "get_job_output" => json!({"type":"object","properties":{"job_id":{"type":"string"},"tail_lines":{"type":"integer","default":80}},"required":["job_id"]}),
        "stop_job" => json!({"type":"object","properties":{"job_id":{"type":"string"}},"required":["job_id"]}),
        "notify_user" => json!({"type":"object","properties":{"title":{"type":"string"},"message":{"type":"string"},"channel":{"type":"string","enum":["auto","windows","linux","desktop","ntfy"],"default":"auto"}},"required":["title","message"]}),
        "memory_write" => json!({"type":"object","properties":{"content":{"type":"string"},"append":{"type":"boolean","default":true}},"required":["content"]}),
        "inspect_ui" => json!({"type":"object","properties":{"window_title":{"type":"string"},"max_elements":{"type":"integer","default":80}}}),
        "click_element" => json!({"type":"object","properties":{"name":{"type":"string"},"window_title":{"type":"string"},"control_type":{"type":"string"},"double":{"type":"boolean","default":false}},"required":["name"]}),
        "prevent_sleep" => json!({"type":"object","properties":{"enabled":{"type":"boolean","default":true},"keep_display_on":{"type":"boolean","default":false}}}),
        "set_volume" => json!({"type":"object","properties":{"action":{"type":"string","enum":["up","down","mute"]},"steps":{"type":"integer","default":5}},"required":["action"]}),
        "browser_open" => json!({"type":"object","properties":{"url":{"type":"string"},"headless":{"type":"boolean","default":true},"wait_until":{"type":"string","enum":["domcontentloaded","load","networkidle"],"default":"domcontentloaded"},"timeout":{"type":"integer","default":30}},"required":["url"]}),
        "browser_click" => json!({"type":"object","properties":{"selector":{"type":"string"},"timeout":{"type":"integer","default":10}},"required":["selector"]}),
        "browser_type" => json!({"type":"object","properties":{"selector":{"type":"string"},"text":{"type":"string"},"press_enter":{"type":"boolean","default":false},"clear":{"type":"boolean","default":true},"timeout":{"type":"integer","default":10}},"required":["selector","text"]}),
        "browser_read" => json!({"type":"object","properties":{"selector":{"type":"string","default":"body"},"max_chars":{"type":"integer","default":20000}}}),
        "browser_screenshot" => json!({"type":"object","properties":{"full_page":{"type":"boolean","default":false}}}),
        "git_status" => json!({"type":"object","properties":{"repo_path":{"type":"string","default":"."}}}),
        "git_diff" => json!({"type":"object","properties":{"repo_path":{"type":"string","default":"."},"staged":{"type":"boolean","default":false},"path":{"type":"string"}}}),
        "git_branch" => json!({"type":"object","properties":{"repo_path":{"type":"string","default":"."},"action":{"type":"string","enum":["list","create","checkout"],"default":"list"},"name":{"type":"string"}}}),
        "git_commit" => json!({"type":"object","properties":{"repo_path":{"type":"string","default":"."},"message":{"type":"string"},"add_all":{"type":"boolean","default":false}},"required":["message"]}),
        "obsidian_list" => json!({"type":"object","properties":{"subdir":{"type":"string"},"limit":{"type":"integer","default":200}}}),
        "obsidian_search" => json!({"type":"object","properties":{"query":{"type":"string"},"subdir":{"type":"string"},"max_results":{"type":"integer","default":20}},"required":["query"]}),
        "obsidian_read" => json!({"type":"object","properties":{"note_path":{"type":"string"},"max_chars":{"type":"integer","default":24000}},"required":["note_path"]}),
        "obsidian_write" => json!({"type":"object","properties":{"note_path":{"type":"string"},"content":{"type":"string"},"mode":{"type":"string","enum":["overwrite","append","create"],"default":"overwrite"}},"required":["note_path","content"]}),
        "agent_bootstrap" => json!({"type":"object","properties":{"include_full_memory":{"type":"boolean","default":false},"max_prompts":{"type":"integer","default":50}}}),
        "prompt_list" => json!({"type":"object","properties":{"query":{"type":"string"},"tag":{"type":"string"},"limit":{"type":"integer","default":50}}}),
        "prompt_get" => json!({"type":"object","properties":{"prompt_id":{"type":"string"}},"required":["prompt_id"]}),
        _ => json!({"type":"object","properties":{}}),
    }
}

pub async fn list_visible_mcp_tools(base: &Path) -> Vec<Value> {
    let cfg_val = config::load_from(base, false);
    let caps = capabilities::get_platform_capabilities();
    let mut out = Vec::new();

    for spec in ToolRegistry::list_by_source("builtin") {
        if security::effective_policy(&spec.name, &cfg_val) == "deny" {
            continue;
        }
        if !capabilities::is_tool_available(&spec.name, &caps).0 {
            continue;
        }
        let ro = spec.risk_tier == RiskTier::ReadOnly;
        out.push(json!({
            "name": spec.name,
            "description": tool_description(&spec.name),
            "inputSchema": tool_input_schema(&spec.name),
            "annotations": {
                "readOnlyHint": ro,
                "destructiveHint": !ro,
                "idempotentHint": ro,
                "openWorldHint": matches!(spec.name.as_str(), "run_command" | "start_job" | "stop_job" | "open_application" | "notify_user" | "memory_write") || spec.name.starts_with("browser_"),
            }
        }));
    }

    let ext = mcp_bridge::list_external_tools(base).await;
    for t in ext {
        if let Some(name) = t.get("name").and_then(|v| v.as_str())
            && security::effective_policy(name, &cfg_val) != "deny"
        {
            out.push(t);
        }
    }
    out
}

fn arg_str(args: &Map<String, Value>, key: &str, default: &str) -> String {
    args.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or(default)
        .to_string()
}

fn arg_bool(args: &Map<String, Value>, key: &str, default: bool) -> bool {
    args.get(key)
        .and_then(|v| v.as_bool())
        .unwrap_or(default)
}

fn arg_i64(args: &Map<String, Value>, key: &str, default: i64) -> i64 {
    args.get(key)
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(default)
}

fn arg_f64(args: &Map<String, Value>, key: &str, default: f64) -> f64 {
    args.get(key)
        .and_then(|v| {
            v.as_f64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(default)
}

fn text_result(text: String, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error,
    })
}

fn item_result(item: Value) -> Value {
    json!({
        "content": [item],
        "isError": false,
    })
}

/// Central PolicyFastMCP-equivalent enforcement pipeline (all 9 gates before dispatch).
pub async fn call_tool_enforced(base: &Path, name: &str, raw_args: Value) -> Value {
    let cfg_val = config::load_from(base, false);
    let mut args = raw_args.as_object().cloned().unwrap_or_default();

    // 1. Rate limit
    let (rl_ok, rl_err) = security::check_rate_limit(base, name, &cfg_val);
    if !rl_ok {
        return text_result(format!("ERROR: {rl_err}"), true);
    }

    // 2. Effective policy (fail-closed)
    let policy = security::effective_policy(name, &cfg_val);
    if policy == "deny" {
        security::audit_log(base, "policy_denied", &format!("tool={name}"));
        return text_result(
            format!("ERROR: Tool '{name}' is denied by security policy."),
            true,
        );
    }

    // 2a. Capability gate
    let caps = capabilities::get_platform_capabilities();
    let (cap_ok, cap_err) = capabilities::is_tool_available(name, &caps);
    if !cap_ok {
        security::audit_log(base, "capability_blocked", &format!("tool={name} reason={cap_err}"));
        return text_result(format!("ERROR: {cap_err}"), true);
    }

    // 2b. Access scope gate (may rewrite default "." / empty cwd)
    let (sc_ok, sc_err) = security::check_access_scope(name, &mut args, &cfg_val);
    if !sc_ok {
        return text_result(format!("ERROR: {sc_err}"), true);
    }

    // 3. Path access gate
    let path_checks: Vec<String> = match name {
        "read_file" | "write_file" | "write_template_file" | "edit_file" | "read_image"
        | "list_directory" | "delete_path" => vec![arg_str(&args, "path", "")],
        "search_files" => vec![arg_str(&args, "root", ".")],
        "move_path" => vec![arg_str(&args, "source", ""), arg_str(&args, "destination", "")],
        "git_status" | "git_diff" | "git_branch" | "git_commit" => {
            vec![arg_str(&args, "repo_path", ".")]
        }
        _ => Vec::new(),
    };
    for p in &path_checks {
        let (ok, reason) = security::check_path_access(base, p, name, &cfg_val);
        if !ok {
            return text_result(format!("ERROR: {reason}"), true);
        }
    }

    // 4. Command denylist gate
    if matches!(name, "run_command" | "start_job") {
        let cmd = arg_str(&args, "command", "");
        let (ok, reason) = security::check_command(base, &cmd, &cfg_val);
        if !ok {
            return text_result(format!("ERROR: {reason}"), true);
        }
    }

    // 5. Approval gate (ask)
    if policy == "ask" {
        let base_c = base.to_path_buf();
        let name_c = name.to_string();
        let args_c = args.clone();
        let cfg_c = cfg_val.clone();
        let (ok, reason) = tokio::task::spawn_blocking(move || {
            security::request_approval(&base_c, &name_c, &args_c, &cfg_c)
        })
        .await
        .unwrap_or((false, "ERROR: approval task panicked".to_string()));
        if !ok {
            if let Some(rest) = reason.strip_prefix("PENDING_APPROVAL:") {
                let mut parts = rest.split(':');
                let apr_id = parts.next().unwrap_or("");
                let t_str = parts.next().unwrap_or("8s").trim_end_matches('s');
                let timeout_s: u64 = t_str.parse().unwrap_or(8);
                let payload = json!({
                    "status": "pending_approval",
                    "approval_id": apr_id,
                    "timeout_seconds": timeout_s,
                    "message": format!("Action '{name}' queued for user approval in Dashboard (id={apr_id}, timeout={timeout_s}s)."),
                });
                return text_result(payload.to_string(), false);
            }
            return text_result(reason, true);
        }
    }

    // 6. Undo snapshot pre-mutation
    match name {
        "write_file" | "write_template_file" | "edit_file" => {
            let p = arg_str(&args, "path", "");
            security::snapshot_for_undo(base, "write_file", &p, "", &cfg_val);
        }
        "delete_path" => {
            let p = arg_str(&args, "path", "");
            security::snapshot_for_undo(base, "delete_path", &p, "", &cfg_val);
        }
        "move_path" => {
            let s = arg_str(&args, "source", "");
            let d = arg_str(&args, "destination", "");
            security::snapshot_for_undo(base, "move_path", &s, &d, &cfg_val);
        }
        _ => {}
    }

    // 7. External MCP forwarding
    if mcp_bridge::parse_external_tool_name(base, name).is_some() {
        return match mcp_bridge::call_external_tool(base, name, &mut args).await {
            Ok(val) => val,
            Err(e) => text_result(format!("ERROR: {e}"), true),
        };
    }

    // 8. Built-in dispatch
    dispatch_builtin(base, name, &args, &cfg_val).await
}

async fn dispatch_builtin(base: &Path, name: &str, args: &Map<String, Value>, cfg_val: &Value) -> Value {
    match name {
        "run_command" => {
            let cmd = arg_str(args, "command", "");
            let shell = arg_str(args, "shell", "");
            let timeout = arg_i64(args, "timeout", 120).max(5) as u64;
            let cwd = args.get("cwd").and_then(|v| v.as_str());
            text_result(core_tools::run_command(base, &cmd, &shell, timeout, cwd, cfg_val).await, false)
        }
        "get_system_info" => text_result(core_tools::get_system_info(base), false),
        "list_processes" => text_result(core_tools::list_processes(&arg_str(args, "name_filter", "")), false),
        "kill_process" => {
            let pid = arg_i64(args, "pid", 0).max(0) as u32;
            let force = arg_bool(args, "force", true);
            text_result(core_tools::kill_process(base, pid, force), false)
        }
        "open_application" => text_result(
            core_tools::open_application(base, &arg_str(args, "target", ""), &arg_str(args, "arguments", "")).await,
            false,
        ),
        "read_file" => {
            let p = arg_str(args, "path", "");
            let mb = arg_i64(args, "max_bytes", 200_000).max(1) as usize;
            let enc = arg_str(args, "encoding", "utf-8");
            let sl = args.get("start_line").and_then(|v| v.as_u64()).map(|n| n as usize);
            let el = args.get("end_line").and_then(|v| v.as_u64()).map(|n| n as usize);
            text_result(core_tools::read_file(&p, mb, &enc, sl, el, cfg_val), false)
        }
        "write_file" => text_result(
            core_tools::write_file(
                base,
                &arg_str(args, "path", ""),
                &arg_str(args, "content", ""),
                arg_bool(args, "append", false),
                arg_bool(args, "make_parents", true),
                &arg_str(args, "encoding", "utf-8"),
                cfg_val,
            ),
            false,
        ),
        "edit_file" => match files_ext::edit_file(
            base,
            &arg_str(args, "path", ""),
            &arg_str(args, "old_text", ""),
            &arg_str(args, "new_text", ""),
            arg_bool(args, "replace_all", false),
            &arg_str(args, "encoding", "utf-8"),
            cfg_val,
        ) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "write_template_file" => match files_ext::write_template_file(
            base,
            &arg_str(args, "path", ""),
            &arg_str(args, "template", ""),
            arg_bool(args, "append", false),
            arg_bool(args, "make_parents", true),
            arg_bool(args, "strict", true),
            &arg_str(args, "encoding", "utf-8"),
            cfg_val,
        ) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "read_image" => match files_ext::read_image(&arg_str(args, "path", "")) {
            Ok(img) => item_result(img),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "list_directory" => text_result(
            core_tools::list_directory(
                &arg_str(args, "path", "."),
                arg_bool(args, "recursive", false),
                &arg_str(args, "pattern", "*"),
                arg_i64(args, "limit", 500).max(1) as usize,
            ),
            false,
        ),
        "search_files" => text_result(
            core_tools::search_files(
                &arg_str(args, "query", ""),
                &arg_str(args, "root", "."),
                arg_i64(args, "max_results", 100).max(1) as usize,
                arg_bool(args, "search_content", false),
            ),
            false,
        ),
        "delete_path" => text_result(
            core_tools::delete_path(base, &arg_str(args, "path", ""), arg_bool(args, "recursive", false)),
            false,
        ),
        "move_path" => text_result(
            core_tools::move_path(
                base,
                &arg_str(args, "source", ""),
                &arg_str(args, "destination", ""),
                arg_bool(args, "overwrite", false),
            ),
            false,
        ),
        "take_screenshot" => match core_tools::take_screenshot(
            base,
            args.get("monitor").and_then(|v| v.as_u64()).map(|n| n as usize),
            &arg_str(args, "window_title", ""),
            &arg_str(args, "region", ""),
            arg_bool(args, "grid", false),
            &arg_str(args, "img_format", "png"),
            arg_i64(args, "quality", 80).clamp(30, 95) as u8,
            arg_i64(args, "max_width", 0).max(0) as u32,
        ) {
            Ok(img) => item_result(img),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "get_screen_info" => text_result(core_tools::get_screen_info(), false),
        "mouse_move" => match core_tools::mouse_move(base, arg_i64(args, "x", 0) as i32, arg_i64(args, "y", 0) as i32) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "mouse_click" => match core_tools::mouse_click(
            base,
            args.get("x").and_then(|v| v.as_i64()).map(|n| n as i32),
            args.get("y").and_then(|v| v.as_i64()).map(|n| n as i32),
            &arg_str(args, "button", "left"),
            arg_i64(args, "clicks", 1).max(1) as u32,
            arg_bool(args, "double", false),
        ) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "mouse_drag" => match core_tools::mouse_drag(
            base,
            arg_i64(args, "start_x", 0) as i32,
            arg_i64(args, "start_y", 0) as i32,
            arg_i64(args, "end_x", 0) as i32,
            arg_i64(args, "end_y", 0) as i32,
            &arg_str(args, "button", "left"),
        ) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "mouse_scroll" => match core_tools::mouse_scroll(
            base,
            arg_i64(args, "clicks", 0) as i32,
            args.get("x").and_then(|v| v.as_i64()).map(|n| n as i32),
            args.get("y").and_then(|v| v.as_i64()).map(|n| n as i32),
        ) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "type_text" => match core_tools::type_text(
            base,
            &arg_str(args, "text", ""),
            arg_bool(args, "use_clipboard", true),
            arg_bool(args, "press_enter", false),
        ) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "press_key" => match core_tools::press_key(base, &arg_str(args, "key", "")) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "clipboard" => match core_tools::clipboard(base, &arg_str(args, "action", "get"), &arg_str(args, "text", ""), cfg_val) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "list_windows" => text_result(core_tools::list_windows(&arg_str(args, "title_filter", ""), cfg_val), false),
        "focus_window" => text_result(core_tools::focus_window(base, &arg_str(args, "title_filter", "")), false),
        "close_window" => text_result(core_tools::close_window(base, &arg_str(args, "title_filter", "")), false),
        "start_job" => match jobs::start_job(
            base,
            &arg_str(args, "command", ""),
            &arg_str(args, "shell", ""),
            args.get("cwd").and_then(|v| v.as_str()),
            &arg_str(args, "label", ""),
            arg_i64(args, "timeout", 900).max(5) as u64,
        ) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "get_job_output" => text_result(
            jobs::get_job_output(base, &arg_str(args, "job_id", ""), arg_i64(args, "tail_lines", 80).max(1) as usize),
            false,
        ),
        "list_jobs" => text_result(jobs::list_jobs(base), false),
        "stop_job" => match jobs::stop_job(base, &arg_str(args, "job_id", "")) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "notify_user" => match productivity::notify_user(
            base,
            &arg_str(args, "title", ""),
            &arg_str(args, "message", ""),
            &arg_str(args, "channel", "auto"),
            cfg_val,
        )
        .await
        {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "memory_read" => text_result(productivity::memory_read(base, cfg_val), false),
        "memory_write" => match productivity::memory_write(base, &arg_str(args, "content", ""), arg_bool(args, "append", true), cfg_val) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "clipboard_history" => text_result(productivity::clipboard_history(base, arg_i64(args, "limit", 15).max(1) as usize), false),
        "clipboard_image" => match productivity::clipboard_image(base) {
            Ok(img) => item_result(img),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "inspect_ui" => match uia::inspect_ui(&arg_str(args, "window_title", ""), arg_i64(args, "max_elements", 80).max(5) as usize) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "click_element" => match uia::click_element(
            base,
            &arg_str(args, "name", ""),
            &arg_str(args, "window_title", ""),
            &arg_str(args, "control_type", ""),
            arg_bool(args, "double", false),
        ) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "wait_for_window" => text_result(
            window_ext::wait_for_window(&arg_str(args, "title_filter", ""), arg_i64(args, "timeout", 15).max(1) as u64).await,
            false,
        ),
        "sleep_seconds" => text_result(window_ext::sleep_seconds(arg_f64(args, "seconds", 1.0)).await, false),
        "resize_move_window" => match window_ext::resize_move_window(
            base,
            &arg_str(args, "title_filter", ""),
            args.get("x").and_then(|v| v.as_i64()).map(|n| n as i32),
            args.get("y").and_then(|v| v.as_i64()).map(|n| n as i32),
            args.get("width").and_then(|v| v.as_i64()).map(|n| n as i32),
            args.get("height").and_then(|v| v.as_i64()).map(|n| n as i32),
        ) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "set_window_state" => match window_ext::set_window_state(base, &arg_str(args, "title_filter", ""), &arg_str(args, "state", "restore")) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "prevent_sleep" => match power_sys::prevent_sleep(base, arg_bool(args, "enabled", true), arg_bool(args, "keep_display_on", false)) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "get_battery_info" => text_result(power_sys::get_battery_info(), false),
        "set_volume" => match power_sys::set_volume(base, &arg_str(args, "action", "up"), arg_i64(args, "steps", 5) as i32) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "lock_screen" => match power_sys::lock_screen(base) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "browser_open" => match browser::browser_open(
            base,
            &arg_str(args, "url", ""),
            arg_bool(args, "headless", true),
            &arg_str(args, "wait_until", "domcontentloaded"),
            arg_i64(args, "timeout", 30).max(5) as u64,
        )
        .await
        {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "browser_click" => match browser::browser_click(base, &arg_str(args, "selector", ""), arg_i64(args, "timeout", 10).max(2) as u64).await {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "browser_type" => match browser::browser_type(
            base,
            &arg_str(args, "selector", ""),
            &arg_str(args, "text", ""),
            arg_bool(args, "press_enter", false),
            arg_bool(args, "clear", true),
            arg_i64(args, "timeout", 10).max(2) as u64,
        )
        .await
        {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "browser_read" => match browser::browser_read(&arg_str(args, "selector", "body"), arg_i64(args, "max_chars", 20_000).max(500) as usize).await {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "browser_screenshot" => match browser::browser_screenshot(base, arg_bool(args, "full_page", false)).await {
            Ok((_path, bytes)) => {
                use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
                item_result(json!({ "type": "image", "data": B64.encode(bytes), "mimeType": "image/png" }))
            }
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "browser_close" => text_result(browser::browser_close(base).await, false),
        "git_status" => text_result(git::git_status(base, &arg_str(args, "repo_path", ".")), false),
        "git_diff" => text_result(git::git_diff(base, &arg_str(args, "repo_path", "."), arg_bool(args, "staged", false), &arg_str(args, "path", "")), false),
        "git_branch" => text_result(git::git_branch(base, &arg_str(args, "repo_path", "."), &arg_str(args, "action", "list"), &arg_str(args, "name", "")), false),
        "git_commit" => text_result(git::git_commit(base, &arg_str(args, "repo_path", "."), &arg_str(args, "message", ""), arg_bool(args, "add_all", false)), false),
        "obsidian_list" => match obsidian::obsidian_list(base, &arg_str(args, "subdir", ""), arg_i64(args, "limit", 200).max(1) as usize, cfg_val) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "obsidian_search" => match obsidian::obsidian_search(base, &arg_str(args, "query", ""), &arg_str(args, "subdir", ""), arg_i64(args, "max_results", 20).max(1) as usize, cfg_val) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "obsidian_read" => match obsidian::obsidian_read(base, &arg_str(args, "note_path", ""), arg_i64(args, "max_chars", 24_000).max(500) as usize, cfg_val) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "obsidian_write" => match obsidian::obsidian_write(base, &arg_str(args, "note_path", ""), &arg_str(args, "content", ""), &arg_str(args, "mode", "overwrite"), cfg_val) {
            Ok(s) => text_result(s, false),
            Err(e) => text_result(format!("ERROR: {e}"), true),
        },
        "agent_bootstrap" => text_result(context::agent_bootstrap(base, arg_bool(args, "include_full_memory", false), arg_i64(args, "max_prompts", 50).max(1) as usize, cfg_val), false),
        "prompt_list" => text_result(context::prompt_list(base, &arg_str(args, "query", ""), &arg_str(args, "tag", ""), arg_i64(args, "limit", 50).max(1) as usize), false),
        "prompt_get" => text_result(context::prompt_get(base, &arg_str(args, "prompt_id", "")), false),
        _ => text_result(format!("ERROR: Unknown tool '{name}'"), true),
    }
}

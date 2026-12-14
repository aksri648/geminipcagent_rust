use crate::config;
use crate::file_io;
use crate::platform;
use crate::security;
use crate::supervisor;
use crate::tools::productivity;
use anyhow::{Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use jiff::Zoned;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;
use std::time::{Duration, SystemTime};
use walkdir::WalkDir;

type ReadCacheKey = (String, usize, String, Option<usize>, Option<usize>);
type ReadCacheVal = (Option<SystemTime>, u64, String);

static READ_CACHE: LazyLock<Mutex<HashMap<ReadCacheKey, ReadCacheVal>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub async fn run_command(
    base: &Path,
    command: &str,
    shell: &str,
    timeout: u64,
    cwd: Option<&str>,
    cfg_val: &Value,
) -> String {
    let clamped_timeout = timeout.clamp(5, 900);
    let soft = config::get_i64(cfg_val, "server.sync_command_soft_timeout", 12).clamp(1, 60) as u64;
    let max_out = config::get_i64(cfg_val, "server.max_output_chars", 50_000).max(1000) as usize;
    let sup = supervisor::get_supervisor(base);
    let meta = match sup.start_job(command, shell, cwd, "", clamped_timeout, true) {
        Ok(m) => m,
        Err(e) => return format!("ERROR: {e}"),
    };
    let job_id = meta.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let wait_dur = if clamped_timeout > soft {
        Duration::from_secs(soft)
    } else {
        Duration::from_secs(clamped_timeout + 3)
    };
    let Some(res) = sup.wait_job_async(&job_id, wait_dur).await else {
        return format!("ERROR: lost job {job_id}");
    };
    let status = res.get("status").and_then(|v| v.as_str()).unwrap_or("running");
    let elapsed = res.get("elapsed_sec").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let stdout = res.get("stdout").and_then(|v| v.as_str()).unwrap_or("");
    let stderr = res.get("stderr").and_then(|v| v.as_str()).unwrap_or("");
    let tail = res.get("tail").and_then(|v| v.as_str()).unwrap_or("");
    let clip = |s: &str| {
        if s.chars().count() > max_out {
            format!("{}\n... [truncated]", s.chars().take(max_out).collect::<String>())
        } else {
            s.to_string()
        }
    };

    match status {
        "completed" | "failed" | "cancelled" => {
            let ec = res
                .get("exit_code")
                .map(|v| v.to_string())
                .unwrap_or_else(|| "null".to_string());
            format!(
                "exit_code: {ec}\nelapsed: {elapsed:.2}s\n--- stdout ---\n{}\n--- stderr ---\n{}",
                clip(stdout),
                clip(stderr)
            )
        }
        "timeout" => format!(
            "TIMEOUT after {clamped_timeout}s (process tree killed)\njob_id: {job_id}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            clip(stdout),
            clip(stderr)
        ),
        _ => {
            let pid = res
                .get("pid")
                .and_then(|v| v.as_u64())
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".to_string());
            format!(
                "RUNNING_IN_BACKGROUND (exceeded soft timeout {soft}s; call get_job_output or stop_job)\njob_id: {job_id}\nstatus: {status}\npid: {pid}\n--- partial output ---\n{}",
                clip(tail)
            )
        }
    }
}

pub fn get_system_info(base: &Path) -> String {
    let sample = platform::collect_system_sample();
    let disp = platform::detect_display_env();
    let procs = platform::list_processes("", 200);
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "unknown".to_string());
    let session = std::env::var("SESSIONNAME").unwrap_or_else(|_| disp.session_type.clone());
    let info = json!({
        "hostname": platform::hostname(),
        "os": platform::os_description(),
        "runtime": format!("rust-{}", env!("CARGO_PKG_VERSION")),
        "cpu_cores": platform::cpu_count(),
        "cpu_usage_pct": sample["cpu_pct"],
        "ram_pct": sample["ram_pct"],
        "ram_total_gb": sample["ram_total_gb"],
        "ram_free_gb": sample["ram_free_gb"],
        "disks": sample["disks"],
        "user": user,
        "session": session,
        "display_server": disp.session_type,
        "processes": procs.len(),
        "active_jobs": supervisor::get_supervisor(base).active_count(),
        "now": security::iso_now(),
    });
    serde_json::to_string_pretty(&info).unwrap_or_else(|_| "{}".to_string())
}

pub fn list_processes(name_filter: &str) -> String {
    let procs = platform::list_processes(name_filter, 200);
    if procs.is_empty() {
        return "No matching processes.".to_string();
    }
    let mut lines: Vec<String> = procs
        .iter()
        .map(|p| {
            let cmd_clip: String = p.cmd.chars().take(120).collect();
            format!("pid={} mem={}KB  {}  {}", p.pid, p.mem_kb, p.name, cmd_clip)
        })
        .collect();
    lines.push(format!("[total shown: {}]", procs.len()));
    lines.join("\n")
}

pub fn kill_process(base: &Path, pid: u32, force: bool) -> String {
    let (ok, msg) = platform::terminate_pid(pid, force);
    security::audit_log(base, "kill_process", &format!("pid={pid} force={force} ok={ok}"));
    if ok {
        format!("OK: {msg}")
    } else {
        format!("ERROR: {msg}")
    }
}

pub async fn open_application(base: &Path, target: &str, arguments: &str) -> String {
    match platform::open_application(target, arguments) {
        Ok(msg) => {
            tokio::time::sleep(Duration::from_millis(1000)).await;
            security::audit_log(base, "open_application", &format!("target={target:?} args={arguments:?}"));
            msg
        }
        Err(e) => format!("ERROR: {e}"),
    }
}

pub fn read_file(
    path_str: &str,
    max_bytes: usize,
    encoding: &str,
    start_line: Option<usize>,
    end_line: Option<usize>,
    cfg_val: &Value,
) -> String {
    let clamped = max_bytes.clamp(1, 5_000_000);
    let p = Path::new(path_str);
    if !p.is_file() {
        return format!("ERROR: file not found: {path_str}");
    }
    let resolved = fs::canonicalize(p)
        .map(|pb| pb.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path_str.to_string());
    let meta = match fs::metadata(p) {
        Ok(m) => m,
        Err(e) => return format!("ERROR: {e}"),
    };
    let mtime = meta.modified().ok();
    let size = meta.len();
    let use_cache = config::get_bool(cfg_val, "features.tool_cache", true);
    let cache_key: ReadCacheKey = (resolved, clamped, encoding.to_string(), start_line, end_line);
    if use_cache
        && let Some((cm, cs, cached)) = READ_CACHE.lock().get(&cache_key)
        && *cm == mtime
        && *cs == size
    {
        return cached.clone();
    }

    let result = if start_line.is_some() || end_line.is_some() {
        let content = match file_io::read_text_preserve_newlines(p, encoding, false, Some(20_000_000)) {
            Ok(s) => s,
            Err(e) => return format!("ERROR: {e}"),
        };
        let lines: Vec<&str> = content.lines().collect();
        let total = lines.len();
        let s = start_line.unwrap_or(1).max(1);
        let e = end_line.unwrap_or(total).min(total);
        if s > total || e < s {
            format!("(empty range {s}-{e} of {total})")
        } else {
            let mut out = lines[s - 1..e]
                .iter()
                .enumerate()
                .map(|(i, line)| format!("{}: {line}", s + i))
                .collect::<Vec<_>>()
                .join("\n");
            out.push_str(&format!("\n[lines {s}-{e} of {total}]"));
            out
        }
    } else {
        let raw = match fs::read(p) {
            Ok(b) => b,
            Err(e) => return format!("ERROR: {e}"),
        };
        let truncated = raw.len() > clamped;
        let slice = if truncated { &raw[..clamped] } else { &raw[..] };
        let mut text = match file_io::decode_bytes_with_encoding(slice, encoding) {
            Ok(s) => s,
            Err(_) => String::from_utf8_lossy(slice).into_owned(),
        };
        if truncated {
            text.push_str(" [truncated]");
        }
        text
    };

    if use_cache {
        let mut cache = READ_CACHE.lock();
        if cache.len() > 100 {
            cache.clear();
        }
        cache.insert(cache_key, (mtime, size, result.clone()));
    }
    result
}

pub fn write_file(
    base: &Path,
    path_str: &str,
    content: &str,
    append: bool,
    make_parents: bool,
    encoding: &str,
    cfg_val: &Value,
) -> String {
    let max_bytes = file_io::get_max_write_bytes(cfg_val);
    match file_io::atomic_write_text(
        Path::new(path_str),
        content,
        encoding,
        append,
        make_parents,
        Some(""),
        Some(max_bytes),
    ) {
        Ok(bytes) => {
            let verb = if append { "appended to" } else { "wrote" };
            let detail = security::sanitize_output(base, &format!("path={path_str} bytes={bytes} append={append}"));
            security::audit_log(base, "write_file", &detail);
            format!("OK: {verb} {path_str} ({} chars, {bytes} bytes)", content.chars().count())
        }
        Err(e) => format!("ERROR: {e}"),
    }
}

pub fn list_directory(path_str: &str, recursive: bool, pattern: &str, limit: usize) -> String {
    let root = Path::new(path_str);
    if !root.is_dir() {
        return format!("ERROR: directory not found: {path_str}");
    }
    let cap = limit.clamp(1, 5000);
    let pat = if pattern.trim().is_empty() {
        "*"
    } else {
        pattern.trim()
    };
    let glob_match = |name: &str| -> bool {
        if pat == "*" {
            return true;
        }
        if let Some(ext) = pat.strip_prefix("*.") {
            return name.to_ascii_lowercase().ends_with(&format!(".{}", ext.to_ascii_lowercase()));
        }
        name.to_ascii_lowercase().contains(&pat.replace('*', "").to_ascii_lowercase())
    };

    let mut entries = Vec::new();
    if recursive {
        for ent in WalkDir::new(root).follow_links(false).into_iter().filter_map(|e| e.ok()) {
            if ent.path() == root {
                continue;
            }
            let name = ent.file_name().to_string_lossy();
            if !glob_match(&name) {
                continue;
            }
            let rel = ent
                .path()
                .strip_prefix(root)
                .map(|r| r.to_string_lossy().into_owned())
                .unwrap_or_else(|_| name.into_owned());
            if ent.file_type().is_dir() {
                entries.push(format!("[D] {rel}"));
            } else {
                let sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
                entries.push(format!("[F] {rel}  {sz}B"));
            }
            if entries.len() >= cap + 1 {
                break;
            }
        }
    } else if let Ok(rd) = fs::read_dir(root) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if !glob_match(&name) {
                continue;
            }
            let meta = ent.metadata().ok();
            if meta.as_ref().map(|m| m.is_dir()).unwrap_or(false) {
                entries.push(format!("[D] {name}"));
            } else {
                let sz = meta.map(|m| m.len()).unwrap_or(0);
                entries.push(format!("[F] {name}  {sz}B"));
            }
        }
    }
    if entries.is_empty() {
        return format!("(empty) {path_str}");
    }
    entries.sort();
    let truncated = entries.len() > cap;
    entries.truncate(cap);
    let mut out = entries.join("\n");
    if truncated {
        out.push_str("\n... [truncated]");
    }
    out
}

pub fn search_files(
    query: &str,
    root_str: &str,
    max_results: usize,
    search_content: bool,
) -> String {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return "ERROR: query is empty".to_string();
    }
    let root = Path::new(root_str);
    if !root.is_dir() {
        return format!("ERROR: root directory not found: {root_str}");
    }
    let cap = max_results.clamp(1, 2000);
    let skip_dirs = [".git", "node_modules", "__pycache__", "$RECYCLE.BIN"];
    let mut matches = Vec::new();
    for ent in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.file_type().is_dir() {
                let nm = e.file_name().to_string_lossy();
                !skip_dirs.iter().any(|s| s.eq_ignore_ascii_case(&nm))
            } else {
                true
            }
        })
        .filter_map(|e| e.ok())
    {
        if matches.len() >= cap {
            break;
        }
        if !ent.file_type().is_file() {
            continue;
        }
        let fn_str = ent.file_name().to_string_lossy();
        let path_disp = ent.path().to_string_lossy().into_owned();
        if !search_content {
            if fn_str.to_ascii_lowercase().contains(&q) {
                matches.push(path_disp);
            }
        } else {
            if security::is_hidden_secret_name(&fn_str) {
                continue;
            }
            let sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
            if sz > 5_000_000 {
                continue;
            }
            if let Ok(txt) = fs::read_to_string(ent.path())
                && txt.to_ascii_lowercase().contains(&q)
            {
                matches.push(path_disp);
            }
        }
    }
    if matches.is_empty() {
        return format!("No matches for '{query}' under {root_str}.");
    }
    format!("{}\n[total: {}]", matches.join("\n"), matches.len())
}

pub fn delete_path(base: &Path, path_str: &str, recursive: bool) -> String {
    let p = Path::new(path_str);
    if !p.exists() {
        return format!("ERROR: path not found: {path_str}");
    }
    let res = if p.is_dir() {
        if !recursive {
            return format!("ERROR: '{path_str}' is a directory; pass recursive=true to delete");
        }
        fs::remove_dir_all(p)
    } else {
        fs::remove_file(p)
    };
    match res {
        Ok(()) => {
            security::audit_log(base, "delete_path", &format!("path={path_str} recursive={recursive}"));
            format!("OK: deleted {path_str}")
        }
        Err(e) => format!("ERROR: {e}"),
    }
}

pub fn move_path(base: &Path, source: &str, destination: &str, overwrite: bool) -> String {
    let src = Path::new(source);
    let dst = Path::new(destination);
    if !src.exists() {
        return format!("ERROR: source not found: {source}");
    }
    if dst.exists() && !overwrite {
        return format!("ERROR: destination already exists: {destination} (pass overwrite=true)");
    }
    if let Some(par) = dst.parent()
        && let Err(e) = fs::create_dir_all(par)
    {
        return format!("ERROR: failed creating destination parent: {e}");
    }
    if dst.exists() && overwrite {
        let _ = if dst.is_dir() {
            fs::remove_dir_all(dst)
        } else {
            fs::remove_file(dst)
        };
    }
    match fs::rename(src, dst) {
        Ok(()) => {
            security::audit_log(base, "move_path", &format!("{source} -> {destination}"));
            format!("OK: moved {source} -> {destination}")
        }
        Err(_) => {
            // Cross-device fallback
            if src.is_file() {
                if let Err(e) = fs::copy(src, dst).and_then(|_| fs::remove_file(src)) {
                    return format!("ERROR: {e}");
                }
                security::audit_log(base, "move_path", &format!("{source} -> {destination}"));
                format!("OK: moved {source} -> {destination}")
            } else {
                format!("ERROR: failed moving directory {source} -> {destination}")
            }
        }
    }
}

pub fn take_screenshot(
    base: &Path,
    monitor: Option<usize>,
    window_title: &str,
    region: &str,
    grid: bool,
    img_format: &str,
    quality: u8,
    max_width: u32,
) -> Result<Value> {
    let (bytes, fmt) = platform::take_screenshot_encoded(
        monitor,
        window_title,
        region,
        grid,
        img_format,
        quality,
        max_width,
    )?;
    let shots = base.join("shots");
    fs::create_dir_all(&shots)?;
    let stamp = Zoned::now().strftime("%Y%m%d_%H%M%S").to_string();
    let ext = if fmt == "jpeg" { "jpg" } else { "png" };
    let path = shots.join(format!("screen_{stamp}.{ext}"));
    fs::write(&path, &bytes)?;
    Ok(json!({
        "type": "image",
        "data": B64.encode(&bytes),
        "mimeType": if fmt == "jpeg" { "image/jpeg" } else { "image/png" },
    }))
}

pub fn get_screen_info() -> String {
    match platform::get_screen_size_and_cursor() {
        Ok((w, h, cx, cy)) => {
            let on_screen = cx >= 0 && cy >= 0 && cx < w as i32 && cy < h as i32;
            format!("resolution: {w}x{h}\ncursor: {cx},{cy}\nprimary_screen_bounds: {on_screen}")
        }
        Err(e) => format!("ERROR: {e}"),
    }
}

pub fn mouse_move(base: &Path, x: i32, y: i32) -> Result<String> {
    let (w, h, _, _) = platform::get_screen_size_and_cursor().unwrap_or((1920, 1080, 0, 0));
    let cx = x.clamp(0, (w as i32 - 1).max(0));
    let cy = y.clamp(0, (h as i32 - 1).max(0));
    platform::mouse_move(cx, cy)?;
    security::audit_log(base, "mouse_move", &format!("{cx},{cy}"));
    Ok(format!("cursor now at {cx},{cy} (screen {w}x{h})"))
}

pub fn mouse_click(
    base: &Path,
    x: Option<i32>,
    y: Option<i32>,
    button: &str,
    clicks: u32,
    double: bool,
) -> Result<String> {
    let n = if double { 2 } else { clicks.max(1) };
    platform::mouse_click(x, y, button, n)?;
    security::audit_log(base, "mouse_click", &format!("btn={button} clicks={n} pos={x:?},{y:?}"));
    Ok(format!("clicked {button} x{n} at {x:?},{y:?}"))
}

pub fn mouse_drag(base: &Path, sx: i32, sy: i32, ex: i32, ey: i32, button: &str) -> Result<String> {
    platform::mouse_drag(sx, sy, ex, ey, button)?;
    security::audit_log(base, "mouse_drag", &format!("({sx},{sy}) -> ({ex},{ey})"));
    Ok(format!("dragged ({sx},{sy}) -> ({ex},{ey})"))
}

pub fn mouse_scroll(base: &Path, clicks: i32, x: Option<i32>, y: Option<i32>) -> Result<String> {
    platform::mouse_scroll(clicks, x, y)?;
    security::audit_log(base, "mouse_scroll", &format!("clicks={clicks}"));
    Ok(format!("scrolled {clicks} clicks"))
}

pub fn type_text(base: &Path, text: &str, use_clipboard: bool, press_enter: bool) -> Result<String> {
    platform::type_text(text, use_clipboard, press_enter)?;
    let n = text.chars().count();
    security::audit_log(base, "type_text", &format!("len={n} enter={press_enter}"));
    Ok(format!(
        "typed {n} characters{}",
        if press_enter { " + enter" } else { "" }
    ))
}

pub fn press_key(base: &Path, key: &str) -> Result<String> {
    platform::press_key(key)?;
    security::audit_log(base, "press_key", key);
    if key.contains('+') {
        Ok(format!("pressed hotkey: {key}"))
    } else {
        Ok(format!("pressed key: {key}"))
    }
}

pub fn clipboard(base: &Path, action: &str, text: &str, cfg_val: &Value) -> Result<String> {
    match action.trim().to_ascii_lowercase().as_str() {
        "set" => {
            platform::clipboard_set(text)?;
            productivity::record_clipboard_entry(base, text, cfg_val);
            security::audit_log(base, "clipboard_set", &format!("len={}", text.chars().count()));
            Ok(format!("OK: clipboard set ({} chars)", text.chars().count()))
        }
        "get" | "" => {
            let val = platform::clipboard_get()?;
            if val.is_empty() {
                Ok("(clipboard empty)".to_string())
            } else {
                productivity::record_clipboard_entry(base, &val, cfg_val);
                Ok(val)
            }
        }
        other => bail!("Invalid clipboard action '{other}': expected 'get' or 'set'"),
    }
}

pub fn list_windows(title_filter: &str, cfg_val: &Value) -> String {
    let filt = title_filter.trim().to_ascii_lowercase();
    let mode = config::get_str(cfg_val, "security.access_scope.mode", "project");
    let allowed_apps: Vec<String> = cfg_val
        .pointer("/security/access_scope/allowed_apps")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let wins: Vec<String> = platform::list_windows()
        .into_iter()
        .filter(|w| filt.is_empty() || w.title.to_ascii_lowercase().contains(&filt))
        .filter(|w| {
            if matches!(mode.as_str(), "app" | "combined") && !allowed_apps.is_empty() {
                security::app_is_allowed(&w.title, &allowed_apps)
            } else {
                true
            }
        })
        .take(200)
        .map(|w| {
            format!(
                "handle={}  {}  {}",
                w.handle,
                if w.active { "[ACTIVE]" } else { "        " },
                w.title
            )
        })
        .collect();
    if wins.is_empty() {
        "No matching windows.".to_string()
    } else {
        wins.join("\n")
    }
}

pub fn focus_window(base: &Path, title_filter: &str) -> String {
    match platform::focus_window(title_filter) {
        Ok(t) => {
            security::audit_log(base, "focus_window", &t);
            format!("focused: {t}")
        }
        Err(e) => format!("ERROR: {e}"),
    }
}

pub fn close_window(base: &Path, title_filter: &str) -> String {
    match platform::close_window(title_filter) {
        Ok(t) => {
            security::audit_log(base, "close_window", &t);
            format!("closed: {t}")
        }
        Err(e) => format!("ERROR: {e}"),
    }
}

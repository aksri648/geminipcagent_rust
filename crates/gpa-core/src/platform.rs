use anyhow::{Result, bail};
use image::{DynamicImage, GenericImageView, ImageFormat, Rgba, imageops::FilterType};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use sysinfo::{Disks, ProcessesToUpdate, System};

pub const SAFE_ENV_VARS: &[&str] = &[
    "PATH",
    "PATHEXT",
    "COMSPEC",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "OS",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PSMODULEPATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "PYTHONPATH",
    "NODE_PATH",
    "PYTHONIOENCODING",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMDATA",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
];

static SYS_STATE: LazyLock<Mutex<(System, Disks, bool)>> = LazyLock::new(|| {
    let mut sys = System::new();
    sys.refresh_cpu_usage();
    sys.refresh_memory();
    let disks = Disks::new_with_refreshed_list();
    Mutex::new((sys, disks, false))
});

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayEnv {
    pub session_type: String,
    pub display: Option<String>,
    pub wayland_display: Option<String>,
    pub xauthority: Option<String>,
    pub xdg_runtime_dir: Option<String>,
    pub dbus_session_bus_address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowInfo {
    pub handle: String,
    pub title: String,
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorInfo {
    pub index: usize,
    pub name: String,
    pub left: i32,
    pub top: i32,
    pub width: u32,
    pub height: u32,
    pub primary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub mem_kb: u64,
    pub name: String,
    pub cmd: String,
}

pub fn os_family() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "other"
    }
}

pub fn os_label() -> &'static str {
    if cfg!(windows) {
        "Windows"
    } else if cfg!(target_os = "linux") {
        "Linux"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "Unknown"
    }
}

pub fn default_server_name() -> &'static str {
    if cfg!(windows) {
        "WindowsPCAgent"
    } else if cfg!(target_os = "linux") {
        "LinuxPCAgent"
    } else if cfg!(target_os = "macos") {
        "MacOSPCAgent"
    } else {
        "PCAgent"
    }
}

pub fn hostname() -> String {
    System::host_name().unwrap_or_else(|| "localhost".to_string())
}

pub fn os_description() -> String {
    let name = System::name().unwrap_or_else(|| os_label().to_string());
    let ver = System::os_version().unwrap_or_default();
    let arch = std::env::consts::ARCH;
    format!("{name} {ver} ({arch})").trim().to_string()
}

pub fn filter_subprocess_env(explicit: Option<&HashMap<String, String>>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (k, v) in std::env::vars() {
        let upper = k.to_ascii_uppercase();
        if SAFE_ENV_VARS.iter().any(|allowed| *allowed == upper) {
            out.insert(k, v);
        }
    }
    if let Some(extra) = explicit {
        for (k, v) in extra {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

pub fn detect_display_env() -> DisplayEnv {
    if cfg!(windows) {
        return DisplayEnv {
            session_type: "windows".to_string(),
            display: Some("windows".to_string()),
            wayland_display: None,
            xauthority: None,
            xdg_runtime_dir: None,
            dbus_session_bus_address: None,
        };
    }
    let display = std::env::var("DISPLAY").ok().filter(|s| !s.trim().is_empty());
    let wayland = std::env::var("WAYLAND_DISPLAY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let xauth = std::env::var("XAUTHORITY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let runtime = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let dbus = std::env::var("DBUS_SESSION_BUS_ADDRESS")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let xdg_type = std::env::var("XDG_SESSION_TYPE")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    let session_type = if wayland.is_some() || xdg_type == "wayland" {
        "wayland"
    } else if display.is_some() || xdg_type == "x11" {
        "x11"
    } else {
        "headless"
    }
    .to_string();

    DisplayEnv {
        session_type,
        display,
        wayland_display: wayland,
        xauthority: xauth,
        xdg_runtime_dir: runtime,
        dbus_session_bus_address: dbus,
    }
}

pub fn gui_env() -> HashMap<String, String> {
    let mut env = filter_subprocess_env(None);
    for k in [
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "XDG_RUNTIME_DIR",
        "XDG_SESSION_TYPE",
        "DBUS_SESSION_BUS_ADDRESS",
    ] {
        if let Ok(v) = std::env::var(k)
            && !v.trim().is_empty()
        {
            env.insert(k.to_string(), v);
        }
    }
    env
}

pub fn find_binary(name: &str, fallbacks: &[&str]) -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        let exts: Vec<&str> = if cfg!(windows) {
            vec!["", ".exe", ".cmd", ".bat"]
        } else {
            vec![""]
        };
        for dir in std::env::split_paths(&path_var) {
            for ext in &exts {
                let candidate = dir.join(format!("{name}{ext}"));
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    for fb in fallbacks {
        let p = PathBuf::from(fb);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

pub fn find_chrome_binary() -> Option<PathBuf> {
    if cfg!(windows) {
        find_binary(
            "chrome",
            &[
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            ],
        )
    } else {
        for name in [
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
            "chrome",
        ] {
            if let Some(p) = find_binary(name, &[]) {
                return Some(p);
            }
        }
        None
    }
}

pub fn default_shell() -> &'static str {
    if cfg!(windows) { "powershell" } else { "bash" }
}

pub fn build_shell_argv(command: &str, shell: &str) -> Vec<String> {
    let sh = if shell.trim().is_empty() {
        default_shell().to_string()
    } else {
        shell.trim().to_ascii_lowercase()
    };
    match sh.as_str() {
        "powershell" | "pwsh" => vec![
            "powershell".to_string(),
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-ExecutionPolicy".to_string(),
            "Bypass".to_string(),
            "-Command".to_string(),
            command.to_string(),
        ],
        "cmd" => vec!["cmd".to_string(), "/C".to_string(), command.to_string()],
        "sh" => vec!["sh".to_string(), "-c".to_string(), command.to_string()],
        _ => {
            if cfg!(windows) {
                vec![
                    "powershell".to_string(),
                    "-NoProfile".to_string(),
                    "-NonInteractive".to_string(),
                    "-ExecutionPolicy".to_string(),
                    "Bypass".to_string(),
                    "-Command".to_string(),
                    command.to_string(),
                ]
            } else {
                vec!["bash".to_string(), "-c".to_string(), command.to_string()]
            }
        }
    }
}

/// Detect Markdown backticks inside PowerShell expandable double-quoted strings or @"..."@ here-strings.
pub fn detect_powershell_backtick_risk(command: &str, shell: &str) -> Option<String> {
    let sh = if shell.trim().is_empty() {
        default_shell()
    } else {
        shell.trim()
    };
    if !matches!(sh.to_ascii_lowercase().as_str(), "powershell" | "pwsh") {
        return None;
    }
    let bytes = command.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_single_here = false;
    let mut in_double_here = false;

    let mut suspect_segments: Vec<String> = Vec::new();
    let mut cur_buf = String::new();

    while i < len {
        let b = bytes[i];
        if in_single_here {
            if b == b'\n' && i + 2 < len && bytes[i + 1] == b'\'' && bytes[i + 2] == b'@' {
                in_single_here = false;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        if in_double_here {
            if b == b'\n' && i + 2 < len && bytes[i + 1] == b'"' && bytes[i + 2] == b'@' {
                if has_inline_markdown_backticks(&cur_buf) {
                    suspect_segments.push(cur_buf.clone());
                }
                cur_buf.clear();
                in_double_here = false;
                i += 3;
                continue;
            }
            cur_buf.push(b as char);
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                if i + 1 < len && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                if i + 1 < len && bytes[i + 1] == b'"' {
                    cur_buf.push('"');
                    i += 2;
                    continue;
                }
                if has_inline_markdown_backticks(&cur_buf) {
                    suspect_segments.push(cur_buf.clone());
                }
                cur_buf.clear();
                in_double = false;
                i += 1;
                continue;
            }
            cur_buf.push(b as char);
            i += 1;
            continue;
        }

        // Top-level code
        if b == b'@' && i + 1 < len {
            if bytes[i + 1] == b'\'' {
                in_single_here = true;
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'"' {
                in_double_here = true;
                cur_buf.clear();
                i += 2;
                continue;
            }
        }
        if b == b'\'' {
            in_single = true;
        } else if b == b'"' {
            in_double = true;
            cur_buf.clear();
        }
        i += 1;
    }

    if !cur_buf.is_empty() && (in_double || in_double_here) && has_inline_markdown_backticks(&cur_buf)
    {
        suspect_segments.push(cur_buf);
    }

    if suspect_segments.is_empty() {
        return None;
    }
    let sample: String = suspect_segments[0].chars().take(80).collect();
    Some(format!(
        "Detected Markdown backtick sequence inside PowerShell double-quoted/expandable string ({sample:?}). \
Use single-quoted literals ('...' or @'...'@) or write_file + --body-file / -F instead."
    ))
}

fn has_inline_markdown_backticks(buf: &str) -> bool {
    let chars: Vec<char> = buf.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '`' {
            // Skip PowerShell escape pairs like `n, `r, `t, ``, `"
            if i + 1 < chars.len() {
                let mut j = i + 1;
                while j < chars.len() && chars[j] != '`' && chars[j] != '\n' && chars[j] != '\r' {
                    j += 1;
                }
                if j < chars.len() && chars[j] == '`' && j > i + 1 && (j - i) <= 120 {
                    let inner = &chars[i + 1..j];
                    if !inner.first().map(|c| c.is_whitespace()).unwrap_or(true)
                        && !inner.last().map(|c| c.is_whitespace()).unwrap_or(true)
                    {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

pub fn restrict_file_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
    }
    #[cfg(windows)]
    {
        let _ = Command::new("icacls")
            .args([
                &path.to_string_lossy().into_owned(),
                "/inheritance:r",
                "/grant:r",
                &format!(
                    "{}:F",
                    std::env::var("USERNAME").unwrap_or_else(|_| "Administrators".to_string())
                ),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    Ok(())
}

pub fn cpu_percent() -> f64 {
    let mut guard = SYS_STATE.lock();
    let (sys, _, primed) = &mut *guard;
    sys.refresh_cpu_usage();
    if !*primed {
        *primed = true;
        drop(guard);
        std::thread::sleep(std::time::Duration::from_millis(80));
        let mut g2 = SYS_STATE.lock();
        g2.0.refresh_cpu_usage();
        let val = g2.0.global_cpu_usage() as f64;
        return (val * 10.0).round() / 10.0;
    }
    let val = sys.global_cpu_usage() as f64;
    (val * 10.0).round() / 10.0
}

pub fn memory_info() -> (f64, f64, f64) {
    let mut guard = SYS_STATE.lock();
    guard.0.refresh_memory();
    let total = guard.0.total_memory() as f64;
    let avail = guard.0.available_memory() as f64;
    let total_gb = total / (1024.0 * 1024.0 * 1024.0);
    let free_gb = avail / (1024.0 * 1024.0 * 1024.0);
    let pct = if total > 0.0 {
        ((total - avail) / total) * 100.0
    } else {
        0.0
    };
    (
        (pct * 10.0).round() / 10.0,
        (total_gb * 10.0).round() / 10.0,
        (free_gb * 10.0).round() / 10.0,
    )
}

pub fn disk_info() -> Value {
    let mut guard = SYS_STATE.lock();
    guard.1.refresh_list();
    guard.1.refresh();
    let mut map = serde_json::Map::new();
    for d in guard.1.list() {
        let mount = d.mount_point().to_string_lossy().into_owned();
        if mount.is_empty() {
            continue;
        }
        if cfg!(target_os = "linux")
            && (mount.starts_with("/snap")
                || mount.starts_with("/run")
                || mount.starts_with("/sys")
                || mount.starts_with("/proc")
                || mount.starts_with("/dev"))
        {
            continue;
        }
        let total = d.total_space() as f64;
        if total <= 0.0 {
            continue;
        }
        let free = d.available_space() as f64;
        let used = (total - free).max(0.0);
        let gb = 1024.0 * 1024.0 * 1024.0;
        let used_pct = ((used / total) * 1000.0).round() / 10.0;
        map.insert(
            mount,
            json!({
                "total_gb": ((total / gb) * 10.0).round() / 10.0,
                "used_gb": ((used / gb) * 10.0).round() / 10.0,
                "free_gb": ((free / gb) * 10.0).round() / 10.0,
                "used_pct": used_pct,
                "free_pct": ((100.0 - used_pct) * 10.0).round() / 10.0,
            }),
        );
    }
    Value::Object(map)
}

pub fn collect_system_sample() -> Value {
    let cpu = cpu_percent();
    let (ram_pct, ram_total_gb, ram_free_gb) = memory_info();
    let disks = disk_info();
    let ts = jiff::Zoned::now().strftime("%H:%M:%S").to_string();
    json!({
        "ts": ts,
        "cpu_pct": cpu,
        "ram_pct": ram_pct,
        "ram_total_gb": ram_total_gb,
        "ram_free_gb": ram_free_gb,
        "disks": disks,
    })
}

pub fn cpu_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

pub fn pid_exists(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        // SAFETY: signal 0 performs existence/permission check without delivering a signal.
        let rc = unsafe { libc::kill(pid as i32, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        let out = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output();
        match out {
            Ok(o) => String::from_utf8_lossy(&o.stdout).contains(&format!("\"{pid}\"")),
            Err(_) => false,
        }
    }
}

pub fn terminate_pid(pid: u32, force: bool) -> (bool, String) {
    if pid == 0 {
        return (false, "Invalid PID 0".to_string());
    }
    #[cfg(unix)]
    {
        let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
        // Try process group first, then direct PID.
        // SAFETY: standard POSIX kill calls.
        let rc_pg = unsafe { libc::killpg(pid as i32, sig) };
        if rc_pg == 0 {
            return (
                true,
                format!(
                    "Sent {} to process group {pid}",
                    if force { "SIGKILL" } else { "SIGTERM" }
                ),
            );
        }
        let rc = unsafe { libc::kill(pid as i32, sig) };
        if rc == 0 {
            return (
                true,
                format!(
                    "Sent {} to pid {pid}",
                    if force { "SIGKILL" } else { "SIGTERM" }
                ),
            );
        }
        let err = std::io::Error::last_os_error();
        (false, format!("Failed to terminate pid {pid}: {err}"))
    }
    #[cfg(windows)]
    {
        let mut args = vec!["/PID".to_string(), pid.to_string(), "/T".to_string()];
        if force {
            args.push("/F".to_string());
        }
        match Command::new("taskkill").args(&args).output() {
            Ok(o) if o.status.success() => (
                true,
                format!("Terminated process tree pid={pid} (force={force})"),
            ),
            Ok(o) => (
                false,
                format!(
                    "taskkill failed: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                ),
            ),
            Err(e) => (false, format!("taskkill error: {e}")),
        }
    }
}

pub fn list_processes(name_filter: &str, limit: usize) -> Vec<ProcessEntry> {
    let mut guard = SYS_STATE.lock();
    guard.0.refresh_processes(ProcessesToUpdate::All);
    let filt = name_filter.trim().to_ascii_lowercase();
    let mut out = Vec::new();
    for (pid, proc_info) in guard.0.processes() {
        let name = proc_info.name().to_string_lossy().into_owned();
        let cmd = proc_info
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        if !filt.is_empty()
            && !name.to_ascii_lowercase().contains(&filt)
            && !cmd.to_ascii_lowercase().contains(&filt)
        {
            continue;
        }
        out.push(ProcessEntry {
            pid: pid.as_u32(),
            mem_kb: proc_info.memory() / 1024,
            name,
            cmd,
        });
        if out.len() >= limit {
            break;
        }
    }
    out.sort_by(|a, b| b.mem_kb.cmp(&a.mem_kb));
    out
}

pub fn active_window_title() -> String {
    #[cfg(windows)]
    {
        let script = r#"
Add-Type @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public class WinTitle {
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int count);
}
"@
$h = [WinTitle]::GetForegroundWindow()
$sb = New-Object System.Text.StringBuilder 512
[void][WinTitle]::GetWindowText($h, $sb, 512)
$sb.ToString()
"#;
        if let Ok(o) = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            && o.status.success()
        {
            return String::from_utf8_lossy(&o.stdout).trim().to_string();
        }
        String::new()
    }
    #[cfg(not(windows))]
    {
        if let Some(xdotool) = find_binary("xdotool", &[])
            && let Ok(o) = Command::new(xdotool)
                .args(["getactivewindow", "getwindowname"])
                .envs(gui_env())
                .output()
            && o.status.success()
        {
            return String::from_utf8_lossy(&o.stdout).trim().to_string();
        }
        if let Some(xprop) = find_binary("xprop", &[])
            && let Ok(o) = Command::new(&xprop)
                .args(["-root", "_NET_ACTIVE_WINDOW"])
                .envs(gui_env())
                .output()
            && o.status.success()
        {
            let txt = String::from_utf8_lossy(&o.stdout);
            if let Some(id) = txt.split_whitespace().last()
                && id.starts_with("0x")
                && let Ok(o2) = Command::new(&xprop)
                    .args(["-id", id, "WM_NAME"])
                    .envs(gui_env())
                    .output()
                && o2.status.success()
            {
                let name = String::from_utf8_lossy(&o2.stdout);
                if let Some(pos) = name.find('=') {
                    return name[pos + 1..].trim().trim_matches('"').to_string();
                }
            }
        }
        String::new()
    }
}

pub fn list_windows() -> Vec<WindowInfo> {
    let active = active_window_title();
    let mut out = Vec::new();
    #[cfg(not(windows))]
    {
        if let Some(wmctrl) = find_binary("wmctrl", &[])
            && let Ok(o) = Command::new(wmctrl)
                .args(["-lG"])
                .envs(gui_env())
                .output()
            && o.status.success()
        {
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 8 {
                    continue;
                }
                let handle = parts[0].to_string();
                let left = parts[2].parse::<i32>().unwrap_or(0);
                let top = parts[3].parse::<i32>().unwrap_or(0);
                let width = parts[4].parse::<i32>().unwrap_or(0);
                let height = parts[5].parse::<i32>().unwrap_or(0);
                let title = parts[7..].join(" ");
                let is_active = !active.is_empty() && title == active;
                out.push(WindowInfo {
                    handle,
                    title,
                    left,
                    top,
                    width,
                    height,
                    active: is_active,
                });
            }
        }
    }
    #[cfg(windows)]
    {
        let script = r#"Get-Process | Where-Object { $_.MainWindowTitle } | ForEach-Object { "$($_.MainWindowHandle)|$($_.MainWindowTitle)" }"#;
        if let Ok(o) = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            && o.status.success()
        {
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                if let Some((h, t)) = line.split_once('|') {
                    let title = t.trim().to_string();
                    out.push(WindowInfo {
                        handle: h.trim().to_string(),
                        title: title.clone(),
                        left: 0,
                        top: 0,
                        width: 0,
                        height: 0,
                        active: !active.is_empty() && title == active,
                    });
                }
            }
        }
    }
    out
}

pub fn open_apps_summary(limit: usize) -> Vec<String> {
    let mut seen = Vec::new();
    for w in list_windows() {
        let t = w.title.trim();
        if !t.is_empty() && !seen.iter().any(|s: &String| s == t) {
            seen.push(t.to_string());
            if seen.len() >= limit {
                break;
            }
        }
    }
    seen
}

pub fn focus_window(title_filter: &str) -> Result<String> {
    let filt = title_filter.trim().to_ascii_lowercase();
    let wins = list_windows();
    let Some(w) = wins
        .iter()
        .find(|w| w.title.to_ascii_lowercase().contains(&filt))
    else {
        bail!("No window matching {title_filter:?}");
    };
    #[cfg(not(windows))]
    {
        let wmctrl = find_binary("wmctrl", &[]).ok_or_else(|| anyhow::anyhow!("wmctrl not installed"))?;
        let st = Command::new(wmctrl)
            .args(["-ia", &w.handle])
            .envs(gui_env())
            .status()?;
        if !st.success() {
            bail!("wmctrl failed focusing window {}", w.handle);
        }
    }
    #[cfg(windows)]
    {
        let escaped = w.title.replace('\'', "''");
        let script = format!(
            "(New-Object -ComObject WScript.Shell).AppActivate('{escaped}')"
        );
        let _ = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status()?;
    }
    Ok(w.title.clone())
}

pub fn close_window(title_filter: &str) -> Result<String> {
    let filt = title_filter.trim().to_ascii_lowercase();
    let wins = list_windows();
    let Some(w) = wins
        .iter()
        .find(|w| w.title.to_ascii_lowercase().contains(&filt))
    else {
        bail!("No window matching {title_filter:?}");
    };
    #[cfg(not(windows))]
    {
        let wmctrl = find_binary("wmctrl", &[]).ok_or_else(|| anyhow::anyhow!("wmctrl not installed"))?;
        let st = Command::new(wmctrl)
            .args(["-ic", &w.handle])
            .envs(gui_env())
            .status()?;
        if !st.success() {
            bail!("wmctrl failed closing window {}", w.handle);
        }
    }
    #[cfg(windows)]
    {
        let handle = w.handle.clone();
        let script = format!(
            "Get-Process | Where-Object {{ $_.MainWindowHandle -eq {handle} }} | ForEach-Object {{ [void]$_.CloseMainWindow() }}"
        );
        let _ = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status()?;
    }
    Ok(w.title.clone())
}

pub fn resize_move_window(
    title_filter: &str,
    x: Option<i32>,
    y: Option<i32>,
    width: Option<i32>,
    height: Option<i32>,
) -> Result<String> {
    let filt = title_filter.trim().to_ascii_lowercase();
    let wins = list_windows();
    let Some(w) = wins
        .iter()
        .find(|w| w.title.to_ascii_lowercase().contains(&filt))
    else {
        bail!("No window matching {title_filter:?}");
    };
    let nx = x.unwrap_or(w.left);
    let ny = y.unwrap_or(w.top);
    let nw = width.unwrap_or(w.width.max(100));
    let nh = height.unwrap_or(w.height.max(100));
    #[cfg(not(windows))]
    {
        let wmctrl = find_binary("wmctrl", &[]).ok_or_else(|| anyhow::anyhow!("wmctrl not installed"))?;
        let _ = Command::new(&wmctrl)
            .args(["-ir", &w.handle, "-b", "remove,maximized_vert,maximized_horz"])
            .envs(gui_env())
            .status();
        let st = Command::new(&wmctrl)
            .args(["-ir", &w.handle, "-e", &format!("0,{nx},{ny},{nw},{nh}")])
            .envs(gui_env())
            .status()?;
        if !st.success() {
            bail!("wmctrl failed resizing window {}", w.title);
        }
    }
    #[cfg(windows)]
    {
        let handle = &w.handle;
        let script = format!(
            "Add-Type 'using System; using System.Runtime.InteropServices; public class W {{ [DllImport(\"user32.dll\")] public static extern bool MoveWindow(IntPtr h, int X, int Y, int nW, int nH, bool r); }}'; [void][W]::MoveWindow([IntPtr]{handle}, {nx}, {ny}, {nw}, {nh}, $true)"
        );
        let _ = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status()?;
    }
    Ok(format!("resized '{}' to pos=({nx},{ny}) size={nw}x{nh}", w.title))
}

pub fn set_window_state(title_filter: &str, state: &str) -> Result<String> {
    let filt = title_filter.trim().to_ascii_lowercase();
    let wins = list_windows();
    let Some(w) = wins
        .iter()
        .find(|w| w.title.to_ascii_lowercase().contains(&filt))
    else {
        bail!("No window matching {title_filter:?}");
    };
    #[cfg(not(windows))]
    {
        match state {
            "minimize" => {
                let xdo = find_binary("xdotool", &[])
                    .ok_or_else(|| anyhow::anyhow!("xdotool not installed (required for minimize)"))?;
                let st = Command::new(xdo)
                    .args(["windowminimize", &w.handle])
                    .envs(gui_env())
                    .status()?;
                if !st.success() {
                    bail!("xdotool failed minimizing {}", w.title);
                }
            }
            "maximize" => {
                let wm = find_binary("wmctrl", &[]).ok_or_else(|| anyhow::anyhow!("wmctrl not installed"))?;
                let st = Command::new(wm)
                    .args(["-ir", &w.handle, "-b", "add,maximized_vert,maximized_horz"])
                    .envs(gui_env())
                    .status()?;
                if !st.success() {
                    bail!("wmctrl failed maximizing {}", w.title);
                }
            }
            "restore" => {
                let wm = find_binary("wmctrl", &[]).ok_or_else(|| anyhow::anyhow!("wmctrl not installed"))?;
                let st = Command::new(wm)
                    .args(["-ir", &w.handle, "-b", "remove,maximized_vert,maximized_horz,hidden"])
                    .envs(gui_env())
                    .status()?;
                if !st.success() {
                    bail!("wmctrl failed restoring {}", w.title);
                }
            }
            _ => bail!("Unsupported window state: {state}"),
        }
    }
    #[cfg(windows)]
    {
        let sw = match state {
            "minimize" => 6,
            "maximize" => 3,
            "restore" => 9,
            _ => bail!("Unsupported window state: {state}"),
        };
        let handle = &w.handle;
        let script = format!(
            "Add-Type 'using System; using System.Runtime.InteropServices; public class W {{ [DllImport(\"user32.dll\")] public static extern bool ShowWindow(IntPtr h, int n); }}'; [void][W]::ShowWindow([IntPtr]{handle}, {sw})"
        );
        let _ = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status()?;
    }
    Ok(format!("set '{}' state={state}", w.title))
}

pub fn open_application(target: &str, arguments: &str) -> Result<String> {
    let tgt = target.trim();
    if tgt.is_empty() {
        bail!("Target application is empty");
    }
    let resolved = find_binary(tgt, &[]).unwrap_or_else(|| PathBuf::from(tgt));
    if !arguments.trim().is_empty() {
        let args: Vec<String> = split_shell_words(arguments);
        let mut cmd = Command::new(&resolved);
        cmd.args(&args)
            .envs(gui_env())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = cmd.spawn()?;
        return Ok(format!("launched pid={}: {} {}", child.id(), resolved.display(), arguments));
    }
    if find_binary(tgt, &[]).is_some() || Path::new(tgt).is_file() {
        let child = Command::new(&resolved)
            .envs(gui_env())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        return Ok(format!("launched pid={}: {}", child.id(), resolved.display()));
    }
    #[cfg(not(windows))]
    {
        let opener = find_binary("xdg-open", &[])
            .ok_or_else(|| anyhow::anyhow!("Application not found and xdg-open unavailable: {tgt}"))?;
        let child = Command::new(opener)
            .arg(tgt)
            .envs(gui_env())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(format!("opened via xdg-open pid={}: {tgt}", child.id()))
    }
    #[cfg(windows)]
    {
        let escaped = tgt.replace('\'', "''");
        let _ = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!("Start-Process -FilePath '{escaped}'"),
            ])
            .spawn()?;
        Ok(format!("opened via Start-Process: {tgt}"))
    }
}

fn split_shell_words(s: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else if c == '\\' && q == '"' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' || c == '\'' {
            quote = Some(c);
        } else if c.is_whitespace() {
            if !cur.is_empty() {
                args.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        args.push(cur);
    }
    args
}

pub fn list_monitors() -> Vec<MonitorInfo> {
    #[cfg(not(windows))]
    {
        if let Some(xrandr) = find_binary("xrandr", &[])
            && let Ok(o) = Command::new(xrandr)
                .args(["--query"])
                .envs(gui_env())
                .output()
            && o.status.success()
        {
            let re = regex::Regex::new(
                r"^(\S+)\s+connected\s+(primary\s+)?(\d+)x(\d+)\+(-?\d+)\+(-?\d+)",
            )
            .unwrap();
            let mut out = Vec::new();
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                if let Some(caps) = re.captures(line) {
                    out.push(MonitorInfo {
                        index: out.len() + 1,
                        name: caps[1].to_string(),
                        primary: caps.get(2).is_some(),
                        width: caps[3].parse().unwrap_or(1920),
                        height: caps[4].parse().unwrap_or(1080),
                        left: caps[5].parse().unwrap_or(0),
                        top: caps[6].parse().unwrap_or(0),
                    });
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    vec![MonitorInfo {
        index: 1,
        name: "primary".to_string(),
        left: 0,
        top: 0,
        width: 1920,
        height: 1080,
        primary: true,
    }]
}

pub fn get_screen_size_and_cursor() -> Result<(u32, u32, i32, i32)> {
    let mons = list_monitors();
    let prim = mons
        .iter()
        .find(|m| m.primary)
        .or_else(|| mons.first());
    let (mut w, mut h) = prim.map(|m| (m.width, m.height)).unwrap_or((1920, 1080));
    let (mut cx, mut cy) = (0i32, 0i32);
    #[cfg(not(windows))]
    {
        if let Some(xdo) = find_binary("xdotool", &[]) {
            if let Ok(o) = Command::new(&xdo)
                .args(["getdisplaygeometry"])
                .envs(gui_env())
                .output()
                && o.status.success()
            {
                let parts: Vec<&str> = std::str::from_utf8(&o.stdout)
                    .unwrap_or("")
                    .split_whitespace()
                    .collect();
                if parts.len() >= 2 {
                    w = parts[0].parse().unwrap_or(w);
                    h = parts[1].parse().unwrap_or(h);
                }
            }
            if let Ok(o) = Command::new(&xdo)
                .args(["getmouselocation", "--shell"])
                .envs(gui_env())
                .output()
                && o.status.success()
            {
                for line in String::from_utf8_lossy(&o.stdout).lines() {
                    if let Some(v) = line.strip_prefix("X=") {
                        cx = v.trim().parse().unwrap_or(cx);
                    } else if let Some(v) = line.strip_prefix("Y=") {
                        cy = v.trim().parse().unwrap_or(cy);
                    }
                }
            }
        }
    }
    #[cfg(windows)]
    {
        let script = "Add-Type -AssemblyName System.Windows.Forms; $b=[System.Windows.Forms.Screen]::PrimaryScreen.Bounds; $p=[System.Windows.Forms.Cursor]::Position; \"$($b.Width) $($b.Height) $($p.X) $($p.Y)\"";
        if let Ok(o) = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            && o.status.success()
        {
            let parts: Vec<&str> = std::str::from_utf8(&o.stdout)
                .unwrap_or("")
                .split_whitespace()
                .collect();
            if parts.len() >= 4 {
                w = parts[0].parse().unwrap_or(w);
                h = parts[1].parse().unwrap_or(h);
                cx = parts[2].parse().unwrap_or(cx);
                cy = parts[3].parse().unwrap_or(cy);
            }
        }
    }
    Ok((w, h, cx, cy))
}

fn draw_grid_overlay(img: &mut DynamicImage, step: u32) {
    let (w, h) = img.dimensions();
    let mut rgba = img.to_rgba8();
    let line_col = Rgba([66, 133, 244, 180]);
    for x in (0..w).step_by(step as usize) {
        for y in 0..h {
            let p = rgba.get_pixel_mut(x, y);
            p[0] = ((p[0] as u16 + line_col[0] as u16) / 2) as u8;
            p[1] = ((p[1] as u16 + line_col[1] as u16) / 2) as u8;
            p[2] = ((p[2] as u16 + line_col[2] as u16) / 2) as u8;
        }
    }
    for y in (0..h).step_by(step as usize) {
        for x in 0..w {
            let p = rgba.get_pixel_mut(x, y);
            p[0] = ((p[0] as u16 + line_col[0] as u16) / 2) as u8;
            p[1] = ((p[1] as u16 + line_col[1] as u16) / 2) as u8;
            p[2] = ((p[2] as u16 + line_col[2] as u16) / 2) as u8;
        }
    }
    *img = DynamicImage::ImageRgba8(rgba);
}

pub fn take_screenshot_encoded(
    monitor: Option<usize>,
    window_title: &str,
    region: &str,
    grid: bool,
    img_format: &str,
    quality: u8,
    max_width: u32,
) -> Result<(Vec<u8>, &'static str)> {
    let disp = detect_display_env();
    let nonce: u64 = rand::random();
    let tmp_png = std::env::temp_dir().join(format!("gpa_shot_{nonce:016x}.png"));

    #[cfg(not(windows))]
    {
        if disp.session_type == "wayland"
            && let Some(grim) = find_binary("grim", &[])
        {
            let st = Command::new(grim).arg(&tmp_png).envs(gui_env()).status()?;
            if !st.success() {
                let _ = fs::remove_file(&tmp_png);
                bail!("grim screenshot failed");
            }
        } else if let Some(scrot) = find_binary("scrot", &[]) {
            let st = Command::new(scrot)
                .args(["-o", &tmp_png.to_string_lossy().into_owned()])
                .envs(gui_env())
                .status()?;
            if !st.success() {
                let _ = fs::remove_file(&tmp_png);
                bail!("scrot screenshot failed");
            }
        } else if let Some(imp) = find_binary("import", &[]) {
            let st = Command::new(imp)
                .args(["-window", "root", &tmp_png.to_string_lossy().into_owned()])
                .envs(gui_env())
                .status()?;
            if !st.success() {
                let _ = fs::remove_file(&tmp_png);
                bail!("ImageMagick import failed");
            }
        } else {
            bail!("No screenshot backend available (install grim for Wayland or scrot for X11)");
        }
    }
    #[cfg(windows)]
    {
        let _ = disp;
        let out_p = tmp_png.to_string_lossy().replace('\'', "''");
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms,System.Drawing; \
$b=[System.Windows.Forms.SystemInformation]::VirtualScreen; \
$bmp=New-Object System.Drawing.Bitmap $b.Width,$b.Height; \
$g=[System.Drawing.Graphics]::FromImage($bmp); \
$g.CopyFromScreen($b.Location,[System.Drawing.Point]::Empty,$b.Size); \
$bmp.Save('{out_p}',[System.Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $bmp.Dispose()"
        );
        let st = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status()?;
        if !st.success() {
            let _ = fs::remove_file(&tmp_png);
            bail!("Windows GDI screenshot failed");
        }
    }

    let raw = fs::read(&tmp_png)?;
    let _ = fs::remove_file(&tmp_png);
    let mut img = image::load_from_memory(&raw)?;

    // Crop by region, window_title, or monitor
    let (img_w, img_h) = img.dimensions();
    if !region.trim().is_empty() {
        let nums: Vec<i32> = region
            .split(',')
            .filter_map(|p| p.trim().parse::<i32>().ok())
            .collect();
        if nums.len() == 4 {
            let x = nums[0].max(0) as u32;
            let y = nums[1].max(0) as u32;
            let w = (nums[2].max(1) as u32).min(img_w.saturating_sub(x));
            let h = (nums[3].max(1) as u32).min(img_h.saturating_sub(y));
            if w > 0 && h > 0 {
                img = img.crop_imm(x, y, w, h);
            }
        }
    } else if !window_title.trim().is_empty() {
        let filt = window_title.trim().to_ascii_lowercase();
        if let Some(w) = list_windows()
            .into_iter()
            .find(|w| w.title.to_ascii_lowercase().contains(&filt))
        {
            let x = w.left.max(0) as u32;
            let y = w.top.max(0) as u32;
            let cw = (w.width.max(1) as u32).min(img_w.saturating_sub(x));
            let ch = (w.height.max(1) as u32).min(img_h.saturating_sub(y));
            if cw > 0 && ch > 0 {
                img = img.crop_imm(x, y, cw, ch);
            }
        }
    } else if let Some(idx) = monitor
        && idx >= 1
    {
        let mons = list_monitors();
        if let Some(m) = mons.get(idx - 1) {
            let x = m.left.max(0) as u32;
            let y = m.top.max(0) as u32;
            let cw = m.width.min(img_w.saturating_sub(x));
            let ch = m.height.min(img_h.saturating_sub(y));
            if cw > 0 && ch > 0 {
                img = img.crop_imm(x, y, cw, ch);
            }
        }
    }

    if max_width > 0 && img.width() > max_width {
        let nh = ((img.height() as f64) * (max_width as f64 / img.width() as f64)).round() as u32;
        img = img.resize_exact(max_width, nh.max(1), FilterType::Lanczos3);
    }
    if grid {
        draw_grid_overlay(&mut img, 200);
    }

    let mut out = Cursor::new(Vec::new());
    if img_format.eq_ignore_ascii_case("jpeg") || img_format.eq_ignore_ascii_case("jpg") {
        let rgb = img.to_rgb8();
        let mut enc = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality.clamp(30, 95));
        enc.encode_image(&rgb)?;
        Ok((out.into_inner(), "jpeg"))
    } else {
        img.write_to(&mut out, ImageFormat::Png)?;
        Ok((out.into_inner(), "png"))
    }
}

pub fn clipboard_get() -> Result<String> {
    #[cfg(windows)]
    {
        let o = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", "Get-Clipboard -Raw"])
            .output()?;
        return Ok(String::from_utf8_lossy(&o.stdout).into_owned());
    }
    #[cfg(not(windows))]
    {
        let disp = detect_display_env();
        if disp.session_type == "wayland"
            && let Some(wl) = find_binary("wl-paste", &[])
        {
            let o = Command::new(wl)
                .args(["--no-newline"])
                .envs(gui_env())
                .output()?;
            if o.status.success() {
                return Ok(String::from_utf8_lossy(&o.stdout).into_owned());
            }
        }
        if let Some(xclip) = find_binary("xclip", &[]) {
            let o = Command::new(xclip)
                .args(["-selection", "clipboard", "-o"])
                .envs(gui_env())
                .output()?;
            if o.status.success() {
                return Ok(String::from_utf8_lossy(&o.stdout).into_owned());
            }
        }
        if let Some(xsel) = find_binary("xsel", &[]) {
            let o = Command::new(xsel)
                .args(["--clipboard", "--output"])
                .envs(gui_env())
                .output()?;
            if o.status.success() {
                return Ok(String::from_utf8_lossy(&o.stdout).into_owned());
            }
        }
        bail!("No clipboard backend available")
    }
}

pub fn clipboard_set(text: &str) -> Result<()> {
    use std::io::Write;
    #[cfg(windows)]
    {
        let mut child = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", "Set-Clipboard -Value ([Console]::In.ReadToEnd())"])
            .stdin(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(text.as_bytes())?;
        }
        child.wait()?;
        return Ok(());
    }
    #[cfg(not(windows))]
    {
        let disp = detect_display_env();
        if disp.session_type == "wayland"
            && let Some(wl) = find_binary("wl-copy", &[])
        {
            let mut child = Command::new(wl)
                .envs(gui_env())
                .stdin(Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(text.as_bytes())?;
            }
            if child.wait()?.success() {
                return Ok(());
            }
        }
        if let Some(xclip) = find_binary("xclip", &[]) {
            let mut child = Command::new(xclip)
                .args(["-selection", "clipboard"])
                .envs(gui_env())
                .stdin(Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(text.as_bytes())?;
            }
            if child.wait()?.success() {
                return Ok(());
            }
        }
        if let Some(xsel) = find_binary("xsel", &[]) {
            let mut child = Command::new(xsel)
                .args(["--clipboard", "--input"])
                .envs(gui_env())
                .stdin(Stdio::piped())
                .spawn()?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(text.as_bytes())?;
            }
            if child.wait()?.success() {
                return Ok(());
            }
        }
        bail!("No clipboard backend available")
    }
}

pub fn clipboard_image_png() -> Result<Vec<u8>> {
    #[cfg(not(windows))]
    {
        let disp = detect_display_env();
        if disp.session_type == "wayland"
            && let Some(wl) = find_binary("wl-paste", &[])
        {
            let o = Command::new(wl)
                .args(["--type", "image/png"])
                .envs(gui_env())
                .output()?;
            if o.status.success() && !o.stdout.is_empty() {
                return Ok(o.stdout);
            }
        }
        if let Some(xclip) = find_binary("xclip", &[]) {
            let o = Command::new(xclip)
                .args(["-selection", "clipboard", "-t", "image/png", "-o"])
                .envs(gui_env())
                .output()?;
            if o.status.success() && !o.stdout.is_empty() {
                return Ok(o.stdout);
            }
        }
        bail!("No image found in clipboard or clipboard backend unavailable")
    }
    #[cfg(windows)]
    {
        let tmp = std::env::temp_dir().join(format!("gpa_clip_{:016x}.png", rand::random::<u64>()));
        let p = tmp.to_string_lossy().replace('\'', "''");
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $i=[System.Windows.Forms.Clipboard]::GetImage(); if($null -eq $i){{ exit 2 }}; $i.Save('{p}',[System.Drawing.Imaging.ImageFormat]::Png)"
        );
        let st = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status()?;
        if !st.success() {
            let _ = fs::remove_file(&tmp);
            bail!("No image found in clipboard");
        }
        let bytes = fs::read(&tmp)?;
        let _ = fs::remove_file(&tmp);
        Ok(bytes)
    }
}

pub fn mouse_move(x: i32, y: i32) -> Result<()> {
    #[cfg(not(windows))]
    {
        let xdo = find_binary("xdotool", &[])
            .ok_or_else(|| anyhow::anyhow!("xdotool not installed (required for mouse control on Linux)"))?;
        let st = Command::new(xdo)
            .args(["mousemove", &x.to_string(), &y.to_string()])
            .envs(gui_env())
            .status()?;
        if !st.success() {
            bail!("xdotool mousemove failed");
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let script = format!("Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point({x},{y})");
        Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status()?;
        Ok(())
    }
}

pub fn mouse_click(x: Option<i32>, y: Option<i32>, button: &str, clicks: u32) -> Result<()> {
    if let (Some(px), Some(py)) = (x, y) {
        mouse_move(px, py)?;
    }
    #[cfg(not(windows))]
    {
        let btn = match button {
            "right" => "3",
            "middle" => "2",
            _ => "1",
        };
        let xdo = find_binary("xdotool", &[]).ok_or_else(|| anyhow::anyhow!("xdotool not installed"))?;
        let st = Command::new(xdo)
            .args(["click", "--repeat", &clicks.max(1).to_string(), btn])
            .envs(gui_env())
            .status()?;
        if !st.success() {
            bail!("xdotool click failed");
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let (down, up) = match button {
            "right" => (0x08, 0x10),
            "middle" => (0x20, 0x40),
            _ => (0x02, 0x04),
        };
        let script = format!(
            "Add-Type 'using System; using System.Runtime.InteropServices; public class M {{ [DllImport(\"user32.dll\")] public static extern void mouse_event(int f,int dx,int dy,int c,int e); }}'; for($i=0;$i -lt {};$i++){{ [M]::mouse_event({down},0,0,0,0); [M]::mouse_event({up},0,0,0,0); Start-Sleep -Milliseconds 60 }}",
            clicks.max(1)
        );
        Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status()?;
        Ok(())
    }
}

pub fn mouse_drag(sx: i32, sy: i32, ex: i32, ey: i32, button: &str) -> Result<()> {
    #[cfg(not(windows))]
    {
        let btn = match button {
            "right" => "3",
            "middle" => "2",
            _ => "1",
        };
        let xdo = find_binary("xdotool", &[]).ok_or_else(|| anyhow::anyhow!("xdotool not installed"))?;
        let st = Command::new(xdo)
            .args([
                "mousemove",
                &sx.to_string(),
                &sy.to_string(),
                "mousedown",
                btn,
                "mousemove",
                &ex.to_string(),
                &ey.to_string(),
                "mouseup",
                btn,
            ])
            .envs(gui_env())
            .status()?;
        if !st.success() {
            bail!("xdotool drag failed");
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let (down, up) = match button {
            "right" => (0x08, 0x10),
            "middle" => (0x20, 0x40),
            _ => (0x02, 0x04),
        };
        mouse_move(sx, sy)?;
        let script = format!(
            "Add-Type 'using System; using System.Runtime.InteropServices; public class M {{ [DllImport(\"user32.dll\")] public static extern void mouse_event(int f,int dx,int dy,int c,int e); }}'; [M]::mouse_event({down},0,0,0,0); Start-Sleep -Milliseconds 120"
        );
        Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status()?;
        mouse_move(ex, ey)?;
        let script2 = format!(
            "Add-Type 'using System; using System.Runtime.InteropServices; public class M {{ [DllImport(\"user32.dll\")] public static extern void mouse_event(int f,int dx,int dy,int c,int e); }}'; [M]::mouse_event({up},0,0,0,0)"
        );
        Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script2])
            .status()?;
        Ok(())
    }
}

pub fn mouse_scroll(clicks: i32, x: Option<i32>, y: Option<i32>) -> Result<()> {
    if let (Some(px), Some(py)) = (x, y) {
        mouse_move(px, py)?;
    }
    #[cfg(not(windows))]
    {
        let btn = if clicks >= 0 { "4" } else { "5" };
        let count = clicks.unsigned_abs().max(1);
        let xdo = find_binary("xdotool", &[]).ok_or_else(|| anyhow::anyhow!("xdotool not installed"))?;
        let st = Command::new(xdo)
            .args(["click", "--repeat", &count.to_string(), btn])
            .envs(gui_env())
            .status()?;
        if !st.success() {
            bail!("xdotool scroll failed");
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let delta = clicks * 120;
        let script = format!(
            "Add-Type 'using System; using System.Runtime.InteropServices; public class M {{ [DllImport(\"user32.dll\")] public static extern void mouse_event(int f,int dx,int dy,int c,int e); }}'; [M]::mouse_event(0x0800,0,0,{delta},0)"
        );
        Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status()?;
        Ok(())
    }
}

pub fn type_text(text: &str, use_clipboard: bool, press_enter: bool) -> Result<()> {
    if use_clipboard {
        let prev = clipboard_get().ok();
        clipboard_set(text)?;
        press_key("ctrl+v")?;
        std::thread::sleep(std::time::Duration::from_millis(250));
        if let Some(p) = prev {
            let _ = clipboard_set(&p);
        }
    } else {
        #[cfg(not(windows))]
        {
            let xdo = find_binary("xdotool", &[]).ok_or_else(|| anyhow::anyhow!("xdotool not installed"))?;
            let st = Command::new(xdo)
                .args(["type", "--delay", "10", "--", text])
                .envs(gui_env())
                .status()?;
            if !st.success() {
                bail!("xdotool type failed");
            }
        }
        #[cfg(windows)]
        {
            let esc = text.replace('\'', "''");
            let script = format!("Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('{esc}')");
            Command::new("powershell")
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .status()?;
        }
    }
    if press_enter {
        press_key("enter")?;
    }
    Ok(())
}

pub fn press_key(key: &str) -> Result<()> {
    let map_token = |tok: &str| -> String {
        match tok.trim().to_ascii_lowercase().as_str() {
            "enter" | "return" => if cfg!(windows) { "ENTER" } else { "Return" }.to_string(),
            "esc" | "escape" => if cfg!(windows) { "ESC" } else { "Escape" }.to_string(),
            "del" | "delete" => if cfg!(windows) { "DELETE" } else { "Delete" }.to_string(),
            "backspace" | "bksp" => if cfg!(windows) { "BACKSPACE" } else { "BackSpace" }.to_string(),
            "tab" => if cfg!(windows) { "TAB" } else { "Tab" }.to_string(),
            "space" => if cfg!(windows) { " " } else { "space" }.to_string(),
            "win" | "super" | "meta" | "cmd" | "command" => {
                if cfg!(windows) { "LWIN" } else { "Super_L" }.to_string()
            }
            "control" | "ctrl" => if cfg!(windows) { "^" } else { "ctrl" }.to_string(),
            "alt" => if cfg!(windows) { "%" } else { "alt" }.to_string(),
            "shift" => if cfg!(windows) { "+" } else { "shift" }.to_string(),
            "up" => if cfg!(windows) { "UP" } else { "Up" }.to_string(),
            "down" => if cfg!(windows) { "DOWN" } else { "Down" }.to_string(),
            "left" => if cfg!(windows) { "LEFT" } else { "Left" }.to_string(),
            "right" => if cfg!(windows) { "RIGHT" } else { "Right" }.to_string(),
            other => other.to_string(),
        }
    };
    #[cfg(not(windows))]
    {
        let xdo = find_binary("xdotool", &[]).ok_or_else(|| anyhow::anyhow!("xdotool not installed"))?;
        let combo = key
            .split('+')
            .map(map_token)
            .collect::<Vec<_>>()
            .join("+");
        let st = Command::new(xdo)
            .args(["key", "--clearmodifiers", &combo])
            .envs(gui_env())
            .status()?;
        if !st.success() {
            bail!("xdotool key failed for {combo}");
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let parts: Vec<String> = key.split('+').map(map_token).collect();
        let seq = if parts.len() == 1 && parts[0].len() > 1 {
            format!("{{{}}}", parts[0])
        } else {
            parts.join("")
        };
        let esc = seq.replace('\'', "''");
        let script = format!("Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('{esc}')");
        Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status()?;
        Ok(())
    }
}

fn linux_systemd_unit_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from(".config"))
        .join("systemd/user/gemini-pc-agent.service")
}

fn linux_xdg_autostart_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from(".config"))
        .join("autostart/gemini-pc-agent.desktop")
}

fn windows_autostart_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Microsoft/Windows/Start Menu/Programs/Startup/GeminiPCAgent.cmd")
}

pub fn build_linux_systemd_unit(base_dir: &Path, exe: &Path) -> String {
    let base = base_dir.to_string_lossy().replace('"', "\\\"");
    let bin = exe.to_string_lossy().replace('"', "\\\"");
    format!(
        "[Unit]\nDescription=Gemini PC Agent Watchdog\nAfter=network-online.target\n\n\
[Service]\nType=simple\nWorkingDirectory=\"{base}\"\nExecStart=\"{bin}\" watchdog\nRestart=on-failure\nRestartSec=5\n\n\
[Install]\nWantedBy=default.target\n"
    )
}

pub fn build_linux_xdg_desktop(base_dir: &Path, exe: &Path) -> String {
    let base = base_dir.to_string_lossy();
    let bin = exe.to_string_lossy();
    format!(
        "[Desktop Entry]\nType=Application\nName=Gemini PC Agent\nExec=\"{bin}\" watchdog\nPath={base}\nX-GNOME-Autostart-enabled=true\n"
    )
}

pub fn autostart_status(_base_dir: &Path) -> Value {
    if cfg!(windows) {
        let p = windows_autostart_path();
        json!({
            "enabled": p.is_file(),
            "path": p.to_string_lossy().into_owned(),
            "backend": "windows_startup",
        })
    } else if find_binary("systemctl", &[]).is_some() {
        let p = linux_systemd_unit_path();
        let enabled = p.is_file()
            && Command::new("systemctl")
                .args(["--user", "is-enabled", "gemini-pc-agent.service"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        json!({
            "enabled": enabled,
            "path": p.to_string_lossy().into_owned(),
            "backend": "systemd_user",
        })
    } else {
        let p = linux_xdg_autostart_path();
        json!({
            "enabled": p.is_file(),
            "path": p.to_string_lossy().into_owned(),
            "backend": "xdg_autostart",
        })
    }
}

pub fn set_autostart(base_dir: &Path, enabled: bool) -> Result<Value> {
    let exe = std::env::current_exe().unwrap_or_else(|_| base_dir.join("gemini-pc-agent"));
    if cfg!(windows) {
        let p = windows_autostart_path();
        if enabled {
            if let Some(par) = p.parent() {
                fs::create_dir_all(par)?;
            }
            let content = format!(
                "@echo off\r\ncd /d \"{}\"\r\nstart \"\" /b \"{}\" watchdog\r\n",
                base_dir.display(),
                exe.display()
            );
            fs::write(&p, content)?;
        } else if p.is_file() {
            fs::remove_file(&p)?;
        }
        return Ok(autostart_status(base_dir));
    }
    if find_binary("systemctl", &[]).is_some() {
        let p = linux_systemd_unit_path();
        if enabled {
            if let Some(par) = p.parent() {
                fs::create_dir_all(par)?;
            }
            fs::write(&p, build_linux_systemd_unit(base_dir, &exe))?;
            let _ = Command::new("systemctl")
                .args(["--user", "daemon-reload"])
                .status();
            let _ = Command::new("systemctl")
                .args(["--user", "enable", "gemini-pc-agent.service"])
                .status();
        } else {
            let _ = Command::new("systemctl")
                .args(["--user", "disable", "--now", "gemini-pc-agent.service"])
                .status();
            if p.is_file() {
                let _ = fs::remove_file(&p);
            }
            let _ = Command::new("systemctl")
                .args(["--user", "daemon-reload"])
                .status();
        }
        return Ok(autostart_status(base_dir));
    }
    let p = linux_xdg_autostart_path();
    if enabled {
        if let Some(par) = p.parent() {
            fs::create_dir_all(par)?;
        }
        fs::write(&p, build_linux_xdg_desktop(base_dir, &exe))?;
    } else if p.is_file() {
        fs::remove_file(&p)?;
    }
    Ok(autostart_status(base_dir))
}

pub fn default_path_denylist() -> Vec<&'static str> {
    if cfg!(windows) {
        vec![
            r"C:\Windows\System32",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            ".git",
            ".ssh",
            "secret-token.txt",
            "admin-token.txt",
            "admin-totp.txt",
            "WSA-Data",
        ]
    } else {
        vec![
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/sudoers",
            "/etc/sudoers.d",
            "/boot",
            "/proc",
            "/sys",
            "/dev",
            ".git",
            ".ssh",
            "secret-token.txt",
            "admin-token.txt",
            "admin-totp.txt",
        ]
    }
}

pub fn default_command_denylist_regex() -> Vec<&'static str> {
    vec![
        r"(?i)\bdiskpart\b",
        r"(?i)\bcipher\s+/w",
        r"(?i)\bformat\s+[a-z]:",
        r#"(?i)Remove-Item\b.*-Recurse\b.*[a-z]:\\($|\s|["'])"#,
        r#"(?i)\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force)\s+(/($|\s|"|')|/\*)"#,
        r"(?i)\bmkfs(\.[a-z0-9]+)?\b",
        r"(?i)\bdd\b.*\bof=/dev/",
        r"(?i)\bchmod\s+(-R\s+)?777\s+/($|\s)",
        r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
    ]
}

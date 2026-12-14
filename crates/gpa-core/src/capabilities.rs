use crate::config;
use crate::platform;
use crate::tool_registry::ToolRegistry;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path;

pub fn tool_capability_requirement(tool_name: &str) -> Option<&'static str> {
    match tool_name {
        "inspect_ui" | "click_element" => Some("uia"),
        "take_screenshot" => Some("screenshot"),
        "get_screen_info" => Some("has_display"),
        "list_windows"
        | "focus_window"
        | "close_window"
        | "wait_for_window"
        | "resize_move_window"
        | "set_window_state" => Some("window_management"),
        "mouse_move" | "mouse_click" | "mouse_drag" | "mouse_scroll" | "type_text"
        | "press_key" => Some("mouse_keyboard"),
        "clipboard" | "clipboard_image" => Some("clipboard"),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformCapabilities {
    pub os_family: String,
    pub os_label: String,
    pub display_server: String,
    pub has_display: bool,
    pub uia: bool,
    pub clipboard: bool,
    pub clipboard_backend: String,
    pub screenshot: bool,
    pub screenshot_backend: String,
    pub mouse_keyboard: bool,
    pub window_management: bool,
    pub window_backend: String,
    pub browser: bool,
    pub notifications: bool,
    pub notification_backend: String,
    pub autostart_backend: String,
}

impl PlatformCapabilities {
    pub fn has(&self, key: &str) -> bool {
        match key {
            "has_display" => self.has_display,
            "uia" => self.uia,
            "clipboard" => self.clipboard,
            "screenshot" => self.screenshot,
            "mouse_keyboard" => self.mouse_keyboard,
            "window_management" => self.window_management,
            "browser" => self.browser,
            "notifications" => self.notifications,
            _ => false,
        }
    }
}

pub struct CapabilityProbeOptions<'a> {
    pub is_windows: bool,
    pub is_linux: bool,
    pub is_macos: bool,
    pub display_server: String,
    pub which: &'a dyn Fn(&str) -> Option<String>,
    pub has_browser_bin: bool,
    pub has_x11_input: bool,
    pub autostart_backend: Option<String>,
}

pub fn detect_with_options(opts: CapabilityProbeOptions<'_>) -> PlatformCapabilities {
    let (os_family, os_label) = if opts.is_windows {
        ("windows", "Windows")
    } else if opts.is_linux {
        ("linux", "Linux")
    } else if opts.is_macos {
        ("macos", "macOS")
    } else {
        ("other", "Unknown")
    };

    let display_server = if opts.display_server.is_empty() {
        if opts.is_windows {
            "windows".to_string()
        } else {
            "headless".to_string()
        }
    } else {
        opts.display_server.to_lowercase()
    };

    let has_display =
        opts.is_windows || display_server == "x11" || display_server == "wayland" || opts.is_macos;
    let uia = opts.is_windows;

    let (clipboard, clipboard_backend) = if opts.is_windows {
        (true, "windows")
    } else if opts.is_macos {
        let ok = (opts.which)("pbcopy").is_some() && (opts.which)("pbpaste").is_some();
        (ok, if ok { "pbcopy" } else { "none" })
    } else if display_server == "wayland"
        && (opts.which)("wl-copy").is_some()
        && (opts.which)("wl-paste").is_some()
    {
        (true, "wl-clipboard")
    } else if has_display && (opts.which)("xclip").is_some() {
        (true, "xclip")
    } else if has_display && (opts.which)("xsel").is_some() {
        (true, "xsel")
    } else {
        (false, "none")
    };

    let (screenshot, screenshot_backend) = if opts.is_windows {
        (true, "windows_gdi")
    } else if !has_display {
        (false, "none")
    } else if display_server == "wayland" && (opts.which)("grim").is_some() {
        (true, "grim")
    } else if (opts.which)("scrot").is_some() {
        (true, "scrot")
    } else if (opts.which)("import").is_some() {
        (true, "imagemagick")
    } else if display_server == "x11" {
        // Native x11rb GetImage fallback
        (true, "x11rb")
    } else {
        (false, "none")
    };

    let mouse_keyboard = if opts.is_windows {
        true
    } else {
        display_server == "x11" && (opts.has_x11_input || (opts.which)("xdotool").is_some())
    };

    let (window_management, window_backend) = if opts.is_windows {
        (true, "win32")
    } else if !has_display {
        (false, "none")
    } else if (opts.which)("wmctrl").is_some() {
        (true, "wmctrl")
    } else if (opts.which)("xdotool").is_some() {
        (true, "xdotool")
    } else {
        (false, "none")
    };

    let (notifications, notification_backend) = if opts.is_windows {
        (true, "windows_toast")
    } else if opts.is_macos {
        let ok = (opts.which)("osascript").is_some();
        (ok, if ok { "osascript" } else { "none" })
    } else {
        let ok = (opts.which)("notify-send").is_some();
        (ok, if ok { "notify-send" } else { "none" })
    };

    let auto_backend = opts.autostart_backend.unwrap_or_else(|| {
        if opts.is_windows {
            "windows_startup".to_string()
        } else if (opts.which)("systemctl").is_some() {
            "systemd_user".to_string()
        } else {
            "xdg_autostart".to_string()
        }
    });

    PlatformCapabilities {
        os_family: os_family.to_string(),
        os_label: os_label.to_string(),
        display_server,
        has_display,
        uia,
        clipboard,
        clipboard_backend: clipboard_backend.to_string(),
        screenshot,
        screenshot_backend: screenshot_backend.to_string(),
        mouse_keyboard,
        window_management,
        window_backend: window_backend.to_string(),
        browser: opts.has_browser_bin,
        notifications,
        notification_backend: notification_backend.to_string(),
        autostart_backend: auto_backend,
    }
}

pub fn get_platform_capabilities() -> PlatformCapabilities {
    let disp = platform::detect_display_env();
    let has_browser = platform::find_chrome_binary().is_some();
    let has_x11_input = disp.session_type == "x11" && disp.display.is_some();
    detect_with_options(CapabilityProbeOptions {
        is_windows: cfg!(windows),
        is_linux: cfg!(target_os = "linux"),
        is_macos: cfg!(target_os = "macos"),
        display_server: disp.session_type,
        which: &|name| platform::find_binary(name, &[]).map(|p| p.to_string_lossy().into_owned()),
        has_browser_bin: has_browser,
        has_x11_input,
        autostart_backend: None,
    })
}

pub fn is_tool_available(tool_name: &str, caps: &PlatformCapabilities) -> (bool, String) {
    let Some(req) = tool_capability_requirement(tool_name) else {
        return (true, String::new());
    };
    if caps.has(req) {
        return (true, String::new());
    }
    (
        false,
        format!(
            "Tool '{}' is unavailable on this host ({} / {}: missing capability '{}').",
            tool_name, caps.os_label, caps.display_server, req
        ),
    )
}

pub fn filter_available_builtin_names(caps: &PlatformCapabilities) -> Vec<String> {
    ToolRegistry::list_by_source("builtin")
        .into_iter()
        .filter(|s| is_tool_available(&s.name, caps).0)
        .map(|s| s.name)
        .collect()
}

pub fn unavailable_builtin_tools(caps: &PlatformCapabilities) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for spec in ToolRegistry::list_by_source("builtin") {
        let (ok, reason) = is_tool_available(&spec.name, caps);
        if !ok {
            out.insert(spec.name, reason);
        }
    }
    out
}

pub fn build_node_summary(
    base_dir: &Path,
    cfg_val: &Value,
    active_jobs: usize,
    caps: Option<&PlatformCapabilities>,
) -> Value {
    let owned_caps;
    let cap_ref = match caps {
        Some(c) => c,
        None => {
            owned_caps = get_platform_capabilities();
            &owned_caps
        }
    };
    let autostart_info = platform::autostart_status(base_dir);
    json!({
        "name": config::get_node_name(cfg_val),
        "hostname": platform::hostname(),
        "platform": cap_ref.os_family,
        "os_label": cap_ref.os_label,
        "display_server": cap_ref.display_server,
        "version": config::get_app_version(base_dir),
        "capabilities": cap_ref,
        "autostart": autostart_info,
        "active_jobs": active_jobs,
    })
}

use crate::platform;
use crate::security;
use anyhow::{Result, bail};
use parking_lot::Mutex;
use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::LazyLock;

static INHIBIT_PROC: LazyLock<Mutex<Option<Child>>> = LazyLock::new(|| Mutex::new(None));

pub fn prevent_sleep(base: &Path, enabled: bool, keep_display_on: bool) -> Result<String> {
    #[cfg(windows)]
    {
        let flags: u32 = if enabled {
            let mut f = 0x8000_0000u32 | 0x0000_0001u32; // ES_CONTINUOUS | ES_SYSTEM_REQUIRED
            if keep_display_on {
                f |= 0x0000_0002; // ES_DISPLAY_REQUIRED
            }
            f
        } else {
            0x8000_0000
        };
        let script = format!(
            "Add-Type 'using System; using System.Runtime.InteropServices; public class P {{ [DllImport(\"kernel32.dll\")] public static extern uint SetThreadExecutionState(uint f); }}'; [void][P]::SetThreadExecutionState({flags})"
        );
        let _ = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status();
        security::audit_log(
            base,
            "prevent_sleep",
            &format!("enabled={enabled} display={keep_display_on}"),
        );
        return Ok(format!(
            "OK: sleep prevention {} (keep_display_on={keep_display_on})",
            if enabled { "enabled" } else { "disabled" }
        ));
    }

    #[cfg(not(windows))]
    {
        let mut guard = INHIBIT_PROC.lock();
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if !enabled {
            security::audit_log(base, "prevent_sleep", "enabled=false");
            return Ok("OK: sleep prevention disabled".to_string());
        }
        let bin = platform::find_binary("systemd-inhibit", &[])
            .ok_or_else(|| anyhow::anyhow!("systemd-inhibit not found"))?;
        let what = if keep_display_on { "idle:sleep" } else { "sleep" };
        let child = Command::new(bin)
            .args([
                &format!("--what={what}"),
                "--who=GeminiPCAgent",
                "--why=Agent task",
                "sleep",
                "infinity",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        *guard = Some(child);
        security::audit_log(
            base,
            "prevent_sleep",
            &format!("enabled=true display={keep_display_on}"),
        );
        Ok(format!(
            "OK: sleep prevention enabled (what={what}, systemd-inhibit)"
        ))
    }
}

pub fn get_battery_info() -> String {
    #[cfg(windows)]
    {
        let script = "Add-Type -AssemblyName System.Windows.Forms; $p=[System.Windows.Forms.SystemInformation]::PowerStatus; \"power=$($p.PowerLineStatus) battery=$([math]::Round($p.BatteryLifePercent*100))% remaining=$($p.BatteryLifeRemaining)s\"" ;
        if let Ok(o) = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            && o.status.success()
        {
            return String::from_utf8_lossy(&o.stdout).trim().to_string();
        }
        return "Battery info unavailable".to_string();
    }
    #[cfg(not(windows))]
    {
        let base = Path::new("/sys/class/power_supply");
        let Ok(entries) = fs::read_dir(base) else {
            return "power: unknown (no /sys/class/power_supply)".to_string();
        };
        let mut lines = Vec::new();
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            let p = ent.path();
            if name.starts_with("BAT") {
                let cap = fs::read_to_string(p.join("capacity")).unwrap_or_default();
                let st = fs::read_to_string(p.join("status")).unwrap_or_default();
                lines.push(format!(
                    "device={name} battery={}% status={}",
                    cap.trim(),
                    st.trim()
                ));
            } else if name.starts_with("AC") || name.starts_with("ADP") {
                let online = fs::read_to_string(p.join("online")).unwrap_or_default();
                lines.push(format!(
                    "power={name} online={}",
                    online.trim() == "1"
                ));
            }
        }
        if lines.is_empty() {
            "power: AC / desktop (no battery detected)".to_string()
        } else {
            lines.join("\n")
        }
    }
}

pub fn set_volume(base: &Path, action: &str, steps: i32) -> Result<String> {
    let act = action.trim().to_ascii_lowercase();
    let st_n = steps.clamp(1, 50);
    #[cfg(windows)]
    {
        let vk = match act.as_str() {
            "mute" => 0xAD,
            "up" => 0xAF,
            "down" => 0xAE,
            other => bail!("Invalid volume action: {other}"),
        };
        let repeat = if act == "mute" { 1 } else { st_n };
        let script = format!(
            "Add-Type 'using System; using System.Runtime.InteropServices; public class V {{ [DllImport(\"user32.dll\")] public static extern void keybd_event(byte bVk,byte bScan,int dwFlags,int dwExtraInfo); }}'; for($i=0;$i -lt {repeat};$i++){{ [V]::keybd_event({vk},0,0,0); [V]::keybd_event({vk},0,2,0) }}"
        );
        Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status()?;
        security::audit_log(base, "set_volume", &format!("action={act} steps={st_n}"));
        return Ok(format!("OK: volume {act} ({repeat} steps)"));
    }
    #[cfg(not(windows))]
    {
        let pct = (st_n * 2).min(100);
        if let Some(wpctl) = platform::find_binary("wpctl", &[]) {
            let args: Vec<String> = match act.as_str() {
                "mute" => vec!["set-mute".into(), "@DEFAULT_AUDIO_SINK@".into(), "toggle".into()],
                "up" => vec!["set-volume".into(), "@DEFAULT_AUDIO_SINK@".into(), format!("{pct}%+")],
                "down" => vec!["set-volume".into(), "@DEFAULT_AUDIO_SINK@".into(), format!("{pct}%-")],
                other => bail!("Invalid volume action: {other}"),
            };
            if Command::new(wpctl).args(&args).envs(platform::gui_env()).status()?.success() {
                security::audit_log(base, "set_volume", &format!("backend=wpctl action={act} pct={pct}%"));
                return Ok(format!("OK: volume {act} via wpctl ({pct}%)"));
            }
        }
        if let Some(pactl) = platform::find_binary("pactl", &[]) {
            let args: Vec<String> = match act.as_str() {
                "mute" => vec!["set-sink-mute".into(), "@DEFAULT_SINK@".into(), "toggle".into()],
                "up" => vec!["set-sink-volume".into(), "@DEFAULT_SINK@".into(), format!("+{pct}%")],
                "down" => vec!["set-sink-volume".into(), "@DEFAULT_SINK@".into(), format!("-{pct}%")],
                other => bail!("Invalid volume action: {other}"),
            };
            if Command::new(pactl).args(&args).envs(platform::gui_env()).status()?.success() {
                security::audit_log(base, "set_volume", &format!("backend=pactl action={act} pct={pct}%"));
                return Ok(format!("OK: volume {act} via pactl ({pct}%)"));
            }
        }
        if let Some(amixer) = platform::find_binary("amixer", &[]) {
            let args: Vec<String> = match act.as_str() {
                "mute" => vec!["set".into(), "Master".into(), "toggle".into()],
                "up" => vec!["set".into(), "Master".into(), format!("{pct}%+")],
                "down" => vec!["set".into(), "Master".into(), format!("{pct}%-")],
                other => bail!("Invalid volume action: {other}"),
            };
            if Command::new(amixer).args(&args).envs(platform::gui_env()).status()?.success() {
                security::audit_log(base, "set_volume", &format!("backend=amixer action={act} pct={pct}%"));
                return Ok(format!("OK: volume {act} via amixer ({pct}%)"));
            }
        }
        bail!("No audio control backend found (wpctl, pactl, or amixer)")
    }
}

pub fn lock_screen(base: &Path) -> Result<String> {
    #[cfg(windows)]
    {
        Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Add-Type 'using System; using System.Runtime.InteropServices; public class L { [DllImport(\"user32.dll\")] public static extern bool LockWorkStation(); }'; [void][L]::LockWorkStation()",
            ])
            .status()?;
        security::audit_log(base, "lock_screen", "windows LockWorkStation");
        return Ok("OK: screen locked".to_string());
    }
    #[cfg(not(windows))]
    {
        for (bin, args) in [
            ("loginctl", vec!["lock-session"]),
            ("cinnamon-screensaver-command", vec!["-l"]),
            ("xdg-screensaver", vec!["lock"]),
        ] {
            if let Some(p) = platform::find_binary(bin, &[])
                && Command::new(p)
                    .args(&args)
                    .envs(platform::gui_env())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            {
                security::audit_log(base, "lock_screen", &format!("backend={bin}"));
                return Ok(format!("OK: screen locked via {bin}"));
            }
        }
        bail!("No screen lock command succeeded (tried loginctl, cinnamon-screensaver-command, xdg-screensaver)")
    }
}

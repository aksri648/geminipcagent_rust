use anyhow::{Result, bail};
use std::path::Path;

#[cfg(windows)]
pub fn inspect_ui(window_title: &str, max_elements: usize) -> Result<String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    let max_n = max_elements.clamp(5, 250);
    let wt_esc = window_title.replace('\'', "''");
    let script = format!(
        r#"Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$root = [System.Windows.Automation.AutomationElement]::RootElement
$target = $null
if ('{wt_esc}' -ne '') {{
  $wins = $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)
  foreach ($w in $wins) {{
    if ($w.Current.Name -like '*{wt_esc}*') {{ $target = $w; break }}
  }}
}} else {{
  $target = [System.Windows.Automation.AutomationElement]::FocusedElement
}}
if ($null -eq $target) {{ Write-Output 'ERROR: target window not found'; exit 1 }}
$els = $target.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
Write-Output ("Window: " + $target.Current.Name + " (" + [Math]::Min($els.Count, {max_n}) + " elements)")
$count = 0
foreach ($e in $els) {{
  if ($count -ge {max_n}) {{ break }}
  $n = $e.Current.Name; $aid = $e.Current.AutomationId; $r = $e.Current.BoundingRectangle
  if (($n -eq '' -and $aid -eq '') -or $r.Width -le 1 -or $r.Height -le 1) {{ continue }}
  $cx = [int]($r.X + $r.Width / 2); $cy = [int]($r.Y + $r.Height / 2)
  $dis = if (-not $e.Current.IsEnabled) {{ ' [DISABLED]' }} else {{ '' }}
  Write-Output ("  [" + $e.Current.ControlType.ProgrammaticName + "] '" + $n + "' [id=" + $aid + "] center=(" + $cx + "," + $cy + ") bounds=" + [int]$r.X + "," + [int]$r.Y + "," + [int]$r.Width + "x" + [int]$r.Height + $dis)
  $count++
}}"#
    );
    let o = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(0x0800_0000)
        .output()?;
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

#[cfg(not(windows))]
pub fn inspect_ui(_window_title: &str, _max_elements: usize) -> Result<String> {
    bail!("Tool 'inspect_ui' is Windows-only (requires .NET UI Automation).")
}

#[cfg(windows)]
pub fn click_element(
    base: &Path,
    name: &str,
    window_title: &str,
    control_type: &str,
    double: bool,
) -> Result<String> {
    use crate::platform;
    use crate::security;
    let tree = inspect_ui(window_title, 200)?;
    let needle = name.trim().to_ascii_lowercase();
    let ct_needle = control_type.trim().to_ascii_lowercase();
    let re = regex::Regex::new(r"\[([^\]]+)\]\s+'([^']*)'\s+\[id=([^\]]*)\]\s+center=\((-?\d+),(-?\d+)\)").unwrap();
    for line in tree.lines() {
        if let Some(caps) = re.captures(line) {
            let ct = caps[1].to_ascii_lowercase();
            let nm = caps[2].to_ascii_lowercase();
            let aid = caps[3].to_ascii_lowercase();
            if (!ct_needle.is_empty() && !ct.contains(&ct_needle))
                || (!nm.contains(&needle) && !aid.contains(&needle))
            {
                continue;
            }
            let cx: i32 = caps[4].parse().unwrap_or(0);
            let cy: i32 = caps[5].parse().unwrap_or(0);
            platform::mouse_click(Some(cx), Some(cy), "left", if double { 2 } else { 1 })?;
            let msg = format!("clicked [{}] '{}' at ({cx},{cy})", &caps[1], &caps[2]);
            security::audit_log(base, "click_element", &msg);
            return Ok(format!("OK: {msg}"));
        }
    }
    bail!("UI element matching name={name:?} control_type={control_type:?} not found")
}

#[cfg(not(windows))]
pub fn click_element(
    _base: &Path,
    _name: &str,
    _window_title: &str,
    _control_type: &str,
    _double: bool,
) -> Result<String> {
    bail!("Tool 'click_element' is Windows-only (requires .NET UI Automation).")
}

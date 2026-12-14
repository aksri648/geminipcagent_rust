use crate::config;
use crate::file_io;
use crate::platform;
use crate::security;
use anyhow::{Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use jiff::Zoned;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn clipboard_history_file(base: &Path) -> PathBuf {
    security::logs_dir(base).join("clipboard-history.json")
}

pub fn record_clipboard_entry(base: &Path, text: &str, cfg_val: &Value) {
    if !config::get_bool(cfg_val, "features.clipboard_history", true) || text.is_empty() {
        return;
    }
    let path = clipboard_history_file(base);
    let mut items = security::read_json_retry(&path, json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    let preview: String = text.chars().take(2000).collect();
    if let Some(last) = items.last()
        && last.get("preview").and_then(|v| v.as_str()) == Some(&preview)
    {
        return;
    }
    items.push(json!({
        "timestamp": security::iso_now(),
        "length": text.chars().count(),
        "preview": security::sanitize_output(base, &preview),
    }));
    if items.len() > 50 {
        let drop_n = items.len() - 50;
        items.drain(0..drop_n);
    }
    let _ = security::write_json_atomic(&path, &Value::Array(items));
}

pub fn clipboard_history(base: &Path, limit: usize) -> String {
    let cap = limit.clamp(1, 50);
    let items = security::read_json_retry(&clipboard_history_file(base), json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    if items.is_empty() {
        return "(clipboard history empty)".to_string();
    }
    items
        .iter()
        .rev()
        .take(cap)
        .map(|it| {
            let ts = it.get("timestamp").and_then(|v| v.as_str()).unwrap_or("");
            let len = it.get("length").and_then(|v| v.as_u64()).unwrap_or(0);
            let prev = it
                .get("preview")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .replace(['\r', '\n'], " ");
            let clipped: String = prev.chars().take(140).collect();
            format!("[{ts}] ({len} chars) {clipped}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn clipboard_image(base: &Path) -> Result<Value> {
    let png = platform::clipboard_image_png()?;
    let shots = base.join("shots");
    fs::create_dir_all(&shots)?;
    let stamp = Zoned::now().strftime("%Y%m%d_%H%M%S").to_string();
    let p = shots.join(format!("clip_{stamp}.png"));
    fs::write(&p, &png)?;
    Ok(json!({
        "type": "image",
        "data": B64.encode(&png),
        "mimeType": "image/png",
    }))
}

pub fn memory_read(base: &Path, cfg_val: &Value) -> String {
    let mem_name = config::get_str(cfg_val, "features.memory_file", "memory.md");
    let fname = Path::new(&mem_name)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "memory.md".to_string());
    let p = base.join(&fname);
    match fs::read_to_string(&p) {
        Ok(txt) if !txt.trim().is_empty() => security::sanitize_output(base, &txt),
        _ => format!("({fname} is empty — use memory_write to save notes)"),
    }
}

pub fn memory_write(base: &Path, content: &str, append: bool, cfg_val: &Value) -> Result<String> {
    if let Some(reason) = security::detect_secret_reason(base, content) {
        bail!("Refused to save {reason} into memory.md.");
    }
    let mem_name = config::get_str(cfg_val, "features.memory_file", "memory.md");
    let fname = Path::new(&mem_name)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "memory.md".to_string());
    let p = base.join(&fname);
    security::snapshot_for_undo(base, "write_file", &p.to_string_lossy(), "", cfg_val);
    let payload = if append && p.is_file() {
        format!("\n\n{content}")
    } else {
        content.to_string()
    };
    file_io::atomic_write_text(&p, &payload, "utf-8", append, true, Some("\n"), None)?;
    let verb = if append { "appended to" } else { "wrote" };
    security::audit_log(
        base,
        "memory_write",
        &format!("file={fname} append={append} chars={}", content.chars().count()),
    );
    Ok(format!("OK: {verb} {fname} ({} chars)", content.chars().count()))
}

pub async fn notify_user(
    base: &Path,
    title: &str,
    message: &str,
    channel: &str,
    cfg_val: &Value,
) -> Result<String> {
    let ch = channel.trim().to_ascii_lowercase();
    let eff = if ch.is_empty() || ch == "auto" {
        let prov = config::get_str(cfg_val, "features.notifications.provider", "windows");
        if prov == "none" { "windows".to_string() } else { prov }
    } else {
        ch
    };
    let title_c: String = title.chars().take(120).collect();
    let msg_c: String = message.chars().take(400).collect();

    if eff == "ntfy" {
        let topic = config::get_str(cfg_val, "features.notifications.topic", "");
        if topic.trim().is_empty() {
            bail!("features.notifications.topic is not configured for ntfy");
        }
        let url = if topic.starts_with("http://") || topic.starts_with("https://") {
            topic
        } else {
            format!("https://ntfy.sh/{}", topic.trim())
        };
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()?;
        let resp = client
            .post(&url)
            .header("Title", &title_c)
            .body(msg_c.clone())
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("ntfy returned HTTP {}", resp.status());
        }
        security::audit_log(base, "notify_user", &format!("channel=ntfy title={title_c:?}"));
        return Ok(format!("OK: ntfy notification sent ({title_c})"));
    }

    #[cfg(windows)]
    {
        let t_esc = title_c.replace('\'', "''");
        let m_esc = msg_c.replace('\'', "''");
        let script = format!(
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null; \
$tpl = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); \
$txt = $tpl.GetElementsByTagName('text'); $txt.Item(0).AppendChild($tpl.CreateTextNode('{t_esc}')) > $null; \
$txt.Item(1).AppendChild($tpl.CreateTextNode('{m_esc}')) > $null; \
$toast = [Windows.UI.Notifications.ToastNotification]::new($tpl); \
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('GeminiPCAgent').Show($toast)"
        );
        let _ = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .status();
        security::audit_log(base, "notify_user", &format!("channel=windows title={title_c:?}"));
        return Ok(format!("OK: Windows toast sent ({title_c})"));
    }

    #[cfg(not(windows))]
    {
        let ns = platform::find_binary("notify-send", &[])
            .ok_or_else(|| anyhow::anyhow!("notify-send not installed"))?;
        let st = Command::new(ns)
            .args([&title_c, &msg_c])
            .envs(platform::gui_env())
            .status()?;
        if !st.success() {
            bail!("notify-send exited with status {st}");
        }
        security::audit_log(base, "notify_user", &format!("channel=linux title={title_c:?}"));
        Ok(format!("OK: desktop notification sent ({title_c})"))
    }
}

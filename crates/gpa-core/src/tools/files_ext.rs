use crate::config;
use crate::file_io;
use crate::security;
use anyhow::{Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

pub fn edit_file(
    base: &Path,
    path_str: &str,
    old_text: &str,
    new_text: &str,
    replace_all: bool,
    encoding: &str,
    cfg_val: &Value,
) -> Result<String> {
    if old_text.is_empty() {
        bail!("old_text must not be empty");
    }
    let p = Path::new(path_str);
    let max_bytes = file_io::get_max_write_bytes(cfg_val);
    let content = file_io::read_text_preserve_newlines(p, encoding, true, Some(max_bytes))?;

    let (eff_old, eff_new) = if content.contains(old_text) {
        (old_text.to_string(), new_text.to_string())
    } else if content.contains("\r\n") && !old_text.contains("\r\n") && old_text.contains('\n') {
        let crlf_old = old_text.replace('\n', "\r\n");
        let crlf_new = new_text.replace("\r\n", "\n").replace('\n', "\r\n");
        if content.contains(&crlf_old) {
            (crlf_old, crlf_new)
        } else {
            bail!("old_text not found in {path_str}");
        }
    } else {
        bail!("old_text not found in {path_str}");
    };

    let count = content.matches(&eff_old).count();
    if !replace_all && count > 1 {
        bail!("old_text matched {count} times in {path_str}; pass replace_all=true or provide more context");
    }
    let (updated, replaced) = if replace_all {
        (content.replace(&eff_old, &eff_new), count)
    } else {
        (content.replacen(&eff_old, &eff_new, 1), 1)
    };
    file_io::atomic_write_text(p, &updated, encoding, false, false, Some(""), Some(max_bytes))?;
    let detail = security::sanitize_output(base, &format!("path={path_str} replacements={replaced}"));
    security::audit_log(base, "edit_file", &detail);
    Ok(format!("OK: edited {path_str} ({replaced} replacement(s))"))
}

pub fn write_template_file(
    base: &Path,
    path_str: &str,
    template: &str,
    append: bool,
    make_parents: bool,
    strict: bool,
    encoding: &str,
    cfg_val: &Value,
) -> Result<String> {
    let (rendered, used) = file_io::render_template_strict(template, strict, cfg_val, base)?;
    let max_bytes = file_io::get_max_write_bytes(cfg_val);
    let written = file_io::atomic_write_text(
        Path::new(path_str),
        &rendered,
        encoding,
        append,
        make_parents,
        Some(""),
        Some(max_bytes),
    )?;
    let verb = if append { "appended to" } else { "wrote" };
    let used_str = if used.is_empty() {
        "none".to_string()
    } else {
        used.join(",")
    };
    security::audit_log(
        base,
        "write_template_file",
        &format!("path={path_str} bytes={written} placeholders={used_str}"),
    );
    Ok(format!(
        "OK: {verb} {path_str} ({} chars, {written} bytes, placeholders={used_str})",
        rendered.chars().count()
    ))
}

pub fn read_image(path_str: &str) -> Result<Value> {
    let p = Path::new(path_str);
    if !p.is_file() {
        bail!("Image file not found: {path_str}");
    }
    let ext = p
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mime = match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "gif" => "image/gif",
        _ => bail!("Unsupported image extension: .{ext}"),
    };
    let meta = fs::metadata(p)?;
    if meta.len() > 15 * 1024 * 1024 {
        bail!("Image exceeds 15 MiB limit ({} bytes)", meta.len());
    }
    let bytes = fs::read(p)?;
    let _ = config::SCHEMA_VERSION;
    Ok(json!({
        "type": "image",
        "data": B64.encode(&bytes),
        "mimeType": mime,
    }))
}

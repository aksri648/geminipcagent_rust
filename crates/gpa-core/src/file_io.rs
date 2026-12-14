use crate::config;
use crate::security;
use anyhow::{Result, bail};
use encoding_rs::Encoding;
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;
use url::Url;

pub const DEFAULT_MAX_WRITE_BYTES: usize = 10 * 1024 * 1024;
pub const MIN_WRITE_BYTES: usize = 65_536;
pub const MAX_WRITE_BYTES_CAP: usize = 52_428_800;

static CUSTOM_PLACEHOLDER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^GPA_CUSTOM_[A-Z0-9_]{1,48}$").unwrap());
static PLACEHOLDER_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{([^{}]*)\}\}").unwrap());

const FORBIDDEN_PLACEHOLDER_KEYWORDS: &[&str] = &[
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "PRIVATE",
    "CREDENTIAL",
    "AUTH",
    "TOTP",
    "COOKIE",
    "BEARER",
];

const DISALLOWED_CODEC_NAMES: &[&str] = &[
    "base64",
    "base64_codec",
    "hex",
    "hex_codec",
    "rot_13",
    "rot13",
    "quopri",
    "quopri_codec",
    "uu",
    "uu_codec",
    "bz2",
    "bz2_codec",
    "zlib",
    "zlib_codec",
    "raw_unicode_escape",
    "unicode_escape",
];

pub fn validate_text_encoding(encoding: &str) -> Result<String> {
    let enc = encoding.trim();
    if enc.is_empty() {
        bail!("Unsupported or disallowed non-text encoding: empty encoding");
    }
    let norm = enc.to_ascii_lowercase().replace('-', "_");
    if DISALLOWED_CODEC_NAMES.contains(&norm.as_str()) {
        bail!("Unsupported or disallowed non-text encoding: {encoding:?}");
    }
    if matches!(
        norm.as_str(),
        "utf_8" | "utf8" | "utf_8_sig" | "ascii" | "us_ascii" | "latin_1" | "latin1" | "iso_8859_1"
    ) {
        return Ok(norm);
    }
    if Encoding::for_label(enc.as_bytes()).is_some() {
        return Ok(enc.to_string());
    }
    bail!("Unsupported or disallowed non-text encoding: {encoding:?}");
}

pub fn decode_bytes_with_encoding(raw: &[u8], encoding: &str) -> Result<String> {
    let norm = validate_text_encoding(encoding)?;
    match norm.as_str() {
        "utf_8" | "utf8" => std::str::from_utf8(raw)
            .map(|s| s.to_string())
            .map_err(|e| anyhow::anyhow!("UTF-8 decode error: {e}")),
        "utf_8_sig" => {
            let s = std::str::from_utf8(raw)
                .map_err(|e| anyhow::anyhow!("UTF-8 decode error: {e}"))?;
            Ok(s.strip_prefix('\u{feff}').unwrap_or(s).to_string())
        }
        "ascii" | "us_ascii" => {
            if let Some(bad) = raw.iter().position(|b| *b > 0x7f) {
                bail!("ASCII decode error at byte offset {bad}");
            }
            Ok(String::from_utf8_lossy(raw).into_owned())
        }
        "latin_1" | "latin1" | "iso_8859_1" => Ok(raw.iter().map(|b| *b as char).collect()),
        other => {
            let enc = Encoding::for_label(other.as_bytes())
                .ok_or_else(|| anyhow::anyhow!("Unsupported encoding: {encoding:?}"))?;
            let (cow, _, had_errors) = enc.decode(raw);
            if had_errors {
                bail!("Failed decoding bytes with encoding {encoding:?}");
            }
            Ok(cow.into_owned())
        }
    }
}

pub fn encode_text_with_encoding(text: &str, encoding: &str) -> Result<Vec<u8>> {
    let norm = validate_text_encoding(encoding)?;
    match norm.as_str() {
        "utf_8" | "utf8" => Ok(text.as_bytes().to_vec()),
        "utf_8_sig" => {
            let mut out = Vec::with_capacity(3 + text.len());
            out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
            out.extend_from_slice(text.as_bytes());
            Ok(out)
        }
        "ascii" | "us_ascii" => {
            if !text.is_ascii() {
                bail!("Text contains non-ASCII characters");
            }
            Ok(text.as_bytes().to_vec())
        }
        "latin_1" | "latin1" | "iso_8859_1" => {
            let mut out = Vec::with_capacity(text.len());
            for ch in text.chars() {
                if (ch as u32) > 0xff {
                    bail!("Text contains character outside latin-1 range: {ch:?}");
                }
                out.push(ch as u8);
            }
            Ok(out)
        }
        other => {
            let enc = Encoding::for_label(other.as_bytes())
                .ok_or_else(|| anyhow::anyhow!("Unsupported encoding: {encoding:?}"))?;
            let (cow, _, had_errors) = enc.encode(text);
            if had_errors {
                bail!("Failed encoding text with encoding {encoding:?}");
            }
            Ok(cow.into_owned())
        }
    }
}

pub fn get_max_write_bytes(cfg_val: &Value) -> usize {
    let raw = cfg_val.pointer("/server/max_write_bytes");
    match raw {
        Some(Value::Bool(_)) | None => DEFAULT_MAX_WRITE_BYTES,
        Some(Value::Number(n)) => n
            .as_i64()
            .map(|v| v.clamp(MIN_WRITE_BYTES as i64, MAX_WRITE_BYTES_CAP as i64) as usize)
            .unwrap_or(DEFAULT_MAX_WRITE_BYTES),
        Some(Value::String(s)) => s
            .trim()
            .parse::<i64>()
            .map(|v| v.clamp(MIN_WRITE_BYTES as i64, MAX_WRITE_BYTES_CAP as i64) as usize)
            .unwrap_or(DEFAULT_MAX_WRITE_BYTES),
        _ => DEFAULT_MAX_WRITE_BYTES,
    }
}

pub fn atomic_write_bytes(
    path: &Path,
    data: &[u8],
    make_parents: bool,
    max_bytes: Option<usize>,
    preserve_mode: bool,
) -> Result<usize> {
    if path.exists() && path.is_dir() {
        bail!("Target path is a directory: {}", path.display());
    }
    if let Some(limit) = max_bytes
        && data.len() > limit
    {
        bail!(
            "Write size ({} bytes) exceeds max_write_bytes limit ({limit} bytes).",
            data.len()
        );
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if make_parents {
        fs::create_dir_all(parent)?;
    } else if !parent.exists() {
        bail!("Parent directory does not exist: {}", parent.display());
    }

    #[cfg(unix)]
    let orig_mode: Option<u32> = if preserve_mode && path.exists() {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).ok().map(|m| m.permissions().mode() & 0o7777)
    } else {
        None
    };
    #[cfg(not(unix))]
    let _ = preserve_mode;

    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let nonce: u64 = rand::random();
    let tmp_path = parent.join(format!(".{fname}.{}.{nonce:016x}.tmp", std::process::id()));

    let write_res = (|| -> Result<()> {
        let mut fh = File::create(&tmp_path)?;
        fh.write_all(data)?;
        fh.flush()?;
        let _ = fh.sync_all();
        drop(fh);

        #[cfg(unix)]
        if let Some(mode) = orig_mode {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode));
        }

        let mut last_err = None;
        for _ in 0..8 {
            match fs::rename(&tmp_path, path) {
                Ok(()) => {
                    last_err = None;
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    std::thread::sleep(Duration::from_millis(30));
                }
            }
        }
        if let Some(e) = last_err {
            return Err(e.into());
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res?;
    Ok(data.len())
}

pub fn atomic_write_text(
    path: &Path,
    content: &str,
    encoding: &str,
    append: bool,
    make_parents: bool,
    newline: Option<&str>,
    max_bytes: Option<usize>,
) -> Result<usize> {
    let enc = validate_text_encoding(encoding)?;
    if path.exists() && path.is_dir() {
        bail!("Target path is a directory: {}", path.display());
    }
    let text = match newline {
        Some("\n") => content.replace("\r\n", "\n").replace('\r', "\n"),
        Some("\r\n") => content
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .replace('\n', "\r\n"),
        _ => content.to_string(),
    };
    let new_bytes = encode_text_with_encoding(&text, &enc)?;
    let limit = max_bytes.unwrap_or_else(|| {
        let c = config::load(false);
        get_max_write_bytes(&c)
    });

    let payload = if append && path.exists() {
        let cur_size = fs::metadata(path).map(|m| m.len() as usize).unwrap_or(0);
        if cur_size.saturating_add(new_bytes.len()) > limit {
            bail!(
                "Combined append size ({} bytes) exceeds max_write_bytes limit ({limit} bytes).",
                cur_size.saturating_add(new_bytes.len())
            );
        }
        let mut existing = fs::read(path)?;
        if existing.len().saturating_add(new_bytes.len()) > limit {
            bail!(
                "Combined append size ({} bytes) exceeds max_write_bytes limit ({limit} bytes).",
                existing.len().saturating_add(new_bytes.len())
            );
        }
        existing.extend_from_slice(&new_bytes);
        existing
    } else {
        new_bytes
    };

    atomic_write_bytes(path, &payload, make_parents, Some(limit), true)
}

pub fn read_text_preserve_newlines(
    path: &Path,
    encoding: &str,
    reject_binary: bool,
    max_bytes: Option<usize>,
) -> Result<String> {
    let enc = validate_text_encoding(encoding)?;
    if let Some(limit) = max_bytes {
        let sz = fs::metadata(path)?.len() as usize;
        if sz > limit {
            bail!("File size ({sz} bytes) exceeds limit ({limit} bytes).");
        }
    }
    let raw = fs::read(path)?;
    if let Some(limit) = max_bytes
        && raw.len() > limit
    {
        bail!("File size ({} bytes) exceeds limit ({limit} bytes).", raw.len());
    }
    if reject_binary && raw.contains(&0u8) {
        bail!("Refusing to edit binary file (NUL bytes detected): {}", path.display());
    }
    decode_bytes_with_encoding(&raw, &enc)
}

fn extract_public_base_url(base_dir: &Path) -> Option<String> {
    let pub_file = base_dir.join("public-url.txt");
    if !pub_file.is_file() {
        return None;
    }
    let content = fs::read_to_string(&pub_file).ok()?;
    let raw = content.lines().map(|l| l.trim()).find(|l| !l.is_empty())?;
    let parsed = Url::parse(raw).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = parsed.host_str()?;
    let host_fmt = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let origin = match parsed.port() {
        Some(p) => format!("{scheme}://{host_fmt}:{p}"),
        None => format!("{scheme}://{host_fmt}"),
    };
    if security::detect_secret_reason(base_dir, &origin).is_some() {
        return None;
    }
    Some(origin)
}

pub fn get_allowed_template_placeholders(
    cfg_val: &Value,
    base_dir: &Path,
) -> (HashMap<String, String>, HashMap<String, String>) {
    let server_host = config::get_str(cfg_val, "server.host", "127.0.0.1");
    let server_host = if server_host.is_empty() {
        "127.0.0.1".to_string()
    } else {
        server_host
    };
    let server_port = config::get_i64(cfg_val, "server.port", 8767);
    let admin_host = "127.0.0.1";
    let admin_port = config::get_i64(cfg_val, "admin.port", 8768);
    let tunnel_https_port = config::get_i64(cfg_val, "tunnel.https_port", 443);

    let host_fmt = if server_host.contains(':') && !server_host.starts_with('[') {
        format!("[{server_host}]")
    } else {
        server_host.clone()
    };

    let mut resolved = HashMap::new();
    resolved.insert(
        "GPA_LOCAL_AGENT_URL".to_string(),
        format!("http://{host_fmt}:{server_port}"),
    );
    resolved.insert(
        "GPA_LOCAL_MCP_URL".to_string(),
        format!("http://{host_fmt}:{server_port}/mcp"),
    );
    resolved.insert(
        "GPA_LOCAL_SSE_URL".to_string(),
        format!("http://{host_fmt}:{server_port}/sse"),
    );
    resolved.insert(
        "GPA_LOCAL_HEALTH_URL".to_string(),
        format!("http://{host_fmt}:{server_port}/health"),
    );
    resolved.insert(
        "GPA_LOCAL_ADMIN_URL".to_string(),
        format!("http://{admin_host}:{admin_port}"),
    );
    resolved.insert("GPA_LOCAL_HOST".to_string(), server_host);
    resolved.insert("GPA_LOCAL_PORT".to_string(), server_port.to_string());
    resolved.insert("GPA_ADMIN_PORT".to_string(), admin_port.to_string());
    resolved.insert(
        "GPA_TUNNEL_HTTPS_PORT".to_string(),
        tunnel_https_port.to_string(),
    );

    let mut unavailable = HashMap::new();
    if let Some(origin) = extract_public_base_url(base_dir) {
        resolved.insert("GPA_PUBLIC_BASE_URL".to_string(), origin);
    } else {
        unavailable.insert(
            "GPA_PUBLIC_BASE_URL".to_string(),
            "public-url.txt is not present or has no valid http(s) origin".to_string(),
        );
    }

    if let Some(custom_map) = cfg_val
        .pointer("/features/template_placeholders")
        .and_then(|v| v.as_object())
    {
        for (raw_k, raw_v) in custom_map {
            let Some(val) = raw_v.as_str() else {
                continue;
            };
            let key = raw_k.trim();
            if !CUSTOM_PLACEHOLDER_RE.is_match(key) {
                unavailable.insert(
                    if key.is_empty() {
                        "<invalid>".to_string()
                    } else {
                        key.to_string()
                    },
                    "invalid custom placeholder name (must match GPA_CUSTOM_[A-Z0-9_]+)".to_string(),
                );
                continue;
            }
            if FORBIDDEN_PLACEHOLDER_KEYWORDS.iter().any(|kw| key.contains(kw)) {
                unavailable.insert(
                    key.to_string(),
                    "blocked: forbidden keyword in placeholder name".to_string(),
                );
                continue;
            }
            if val.len() > 2048 {
                unavailable.insert(
                    key.to_string(),
                    "blocked: custom placeholder value exceeds 2048 chars".to_string(),
                );
                continue;
            }
            if security::detect_secret_reason(base_dir, val).is_some() {
                unavailable.insert(
                    key.to_string(),
                    "blocked: value matches secret/credential pattern".to_string(),
                );
                continue;
            }
            resolved.insert(key.to_string(), val.to_string());
        }
    }

    (resolved, unavailable)
}

pub fn render_template_strict(
    template: &str,
    strict: bool,
    cfg_val: &Value,
    base_dir: &Path,
) -> Result<(String, Vec<String>)> {
    let (allowed, unavailable) = get_allowed_template_placeholders(cfg_val, base_dir);
    let mut unknown = BTreeSet::new();
    let mut blocked = Vec::new();
    let mut used = BTreeSet::new();

    let rendered = PLACEHOLDER_TOKEN_RE
        .replace_all(template, |caps: &regex::Captures<'_>| {
            let raw_name = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
            if let Some(val) = allowed.get(raw_name) {
                if security::detect_secret_reason(base_dir, val).is_some() {
                    blocked.push(format!(
                        "{raw_name} (blocked: value matches secret/credential pattern)"
                    ));
                    return caps[0].to_string();
                }
                used.insert(raw_name.to_string());
                val.clone()
            } else if let Some(reason) = unavailable.get(raw_name) {
                blocked.push(format!("{raw_name} ({reason})"));
                caps[0].to_string()
            } else {
                if strict {
                    unknown.insert(if raw_name.is_empty() {
                        "<empty>".to_string()
                    } else {
                        raw_name.to_string()
                    });
                }
                caps[0].to_string()
            }
        })
        .into_owned();

    if !blocked.is_empty() {
        bail!(
            "Blocked/unavailable template placeholder(s): {}",
            blocked.join(", ")
        );
    }
    if strict && !unknown.is_empty() {
        let mut allowed_keys: Vec<&str> = allowed.keys().map(|s| s.as_str()).collect();
        allowed_keys.sort();
        let unk: Vec<String> = unknown.into_iter().collect();
        bail!(
            "Unknown template placeholder(s): {}. Allowed placeholders: {}",
            unk.join(", "),
            allowed_keys.join(", ")
        );
    }
    Ok((rendered, used.into_iter().collect()))
}

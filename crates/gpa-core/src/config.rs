use crate::platform;
use anyhow::{Result, bail};
use jiff::Zoned;
use parking_lot::RwLock;
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::SystemTime;

pub const SCHEMA_VERSION: i64 = 2;

static CONFIG_LOCK: LazyLock<RwLock<ConfigCache>> = LazyLock::new(|| RwLock::new(ConfigCache::default()));

static SENSITIVE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(token|secret|password|passwd|api_?key|hmac|private_?key|credential|auth_key|bearer)").unwrap()
});

static SENSITIVE_VAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(TEST_[A-Z_]*CANARY[^\s"']*|ghp_[A-Za-z0-9]{10,}|sk-[A-Za-z0-9]{10,}|token=[^&\s]+)"#).unwrap()
});

#[derive(Default)]
struct ConfigCache {
    cached_base: Option<PathBuf>,
    cached_mtime: Option<SystemTime>,
    cached_data: Option<Value>,
    last_migration_report: Option<Value>,
    last_migration_orig: Option<Value>,
}

pub fn base_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("GPA_BASE_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(cwd) = std::env::current_dir()
        && (cwd.join("config.example.json").is_file() || cwd.join("VERSION").is_file())
    {
        return cwd;
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        for _ in 0..4 {
            if let Some(dir) = cur {
                if dir.join("config.example.json").is_file() || dir.join("VERSION").is_file() {
                    return dir.to_path_buf();
                }
                cur = dir.parent();
            } else {
                break;
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub fn config_file(base: &Path) -> PathBuf {
    base.join("config.json")
}

pub fn get_app_version(base: &Path) -> String {
    let vp = base.join("VERSION");
    match fs::read_to_string(&vp) {
        Ok(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                "1.7.0".to_string()
            } else {
                trimmed.to_string()
            }
        }
        Err(_) => env!("CARGO_PKG_VERSION").to_string(),
    }
}

pub fn default_config() -> Value {
    json!({
        "version": SCHEMA_VERSION,
        "server": {
            "name": "",
            "host": "127.0.0.1",
            "port": 8767,
            "session_idle_timeout": 1800,
            "max_output_chars": 50000,
            "stateless_http": true,
            "keep_alive_timeout": 120,
            "sync_command_soft_timeout": 12,
            "max_concurrent_jobs": 8,
            "max_job_log_bytes": 5242880,
            "max_write_bytes": 10485760
        },
        "tunnel": {
            "mode": "tailscale",
            "target_port": 8767,
            "expose": "private",
            "https_port": 443,
            "force_overwrite": false
        },
        "auth": {
            "enabled": true,
            "mode": "oauth",
            "token_file": "secret-token.txt",
            "public_base_url": "",
            "oauth_access_ttl_seconds": 3600,
            "oauth_refresh_ttl_seconds": 2592000,
            "oauth_refresh_grace_seconds": 60,
            "oauth_rotate_refresh_tokens": true,
            "oauth_allowed_redirect_hosts": []
        },
        "admin": {
            "enabled": true,
            "host": "127.0.0.1",
            "port": 8768,
            "token_file": "admin-token.txt",
            "session_minutes": 120,
            "totp": false
        },
        "security": {
            "default_policy": "deny",
            "tool_policy": {},
            "path_allowlist": [],
            "path_denylist": platform::default_path_denylist(),
            "command_denylist_regex": platform::default_command_denylist_regex(),
            "rate_limit": {
                "per_minute": 60,
                "per_hour": 300,
                "per_day": 2000
            },
            "require_approval": true,
            "approval_timeout_seconds": 8,
            "undo_enabled": true,
            "undo_max_snapshots": 20,
            "access_scope": {
                "mode": "project",
                "allowed_projects": [],
                "allowed_apps": [],
                "restrict_global_gui": true
            }
        },
        "features": {
            "clipboard_history": true,
            "snapshot_gallery": true,
            "shots_max_files": 50,
            "prompt_library": true,
            "scheduled_tasks": true,
            "memory_file": "memory.md",
            "agent_persona": "coding",
            "obsidian_vault_dir": "",
            "obsidian_export_dir": "",
            "tool_cache": true,
            "template_placeholders": {},
            "notifications": {
                "provider": "windows",
                "topic": ""
            }
        },
        "logging": {
            "audit_max_bytes": 10485760,
            "record_tool_args": true,
            "record_tool_results": false,
            "record_duration": true
        }
    })
}

pub fn merge_preserving_lists(base: &Value, over: &Value) -> Value {
    match (base, over) {
        (Value::Object(b), Value::Object(o)) => {
            let mut out = b.clone();
            for (k, v) in o {
                let merged = if let Some(bv) = out.get(k) {
                    if bv.is_object() && v.is_object() {
                        merge_preserving_lists(bv, v)
                    } else {
                        v.clone()
                    }
                } else {
                    v.clone()
                };
                out.insert(k.clone(), merged);
            }
            Value::Object(out)
        }
        (_, v) => v.clone(),
    }
}

fn apply_legacy_auth_mode_default(raw: &mut Value) {
    if let Some(auth) = raw.get_mut("auth").and_then(|v| v.as_object_mut())
        && !auth.contains_key("mode")
        && auth.contains_key("token_file")
    {
        auth.insert("mode".to_string(), json!("token"));
    }
}

fn as_clamped_i64(v: Option<&Value>, fallback: i64, min: i64, max: i64) -> i64 {
    let val = match v {
        Some(Value::Bool(_)) | None => fallback,
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(fallback),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(fallback),
        _ => fallback,
    };
    val.clamp(min, max)
}

fn as_i64_strict(v: Option<&Value>, fallback: i64) -> Result<i64> {
    match v {
        None | Some(Value::Null) => Ok(fallback),
        Some(Value::Bool(_)) => bail!("boolean is not a valid integer"),
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| {
                n.as_f64().and_then(|f| {
                    if f.fract() == 0.0 {
                        Some(f as i64)
                    } else {
                        None
                    }
                })
            })
            .ok_or_else(|| anyhow::anyhow!("invalid integer value")),
        Some(Value::String(s)) => s
            .trim()
            .parse::<i64>()
            .map_err(|_| anyhow::anyhow!("invalid integer string: {s}")),
        _ => bail!("invalid integer value"),
    }
}

pub fn validate(cfg: &mut Value) -> Result<()> {
    let obj = match cfg.as_object_mut() {
        Some(o) => o,
        None => bail!("config must be a JSON object"),
    };

    // Force admin.host = 127.0.0.1
    let admin = obj
        .entry("admin")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("admin must be an object"))?;
    admin.insert("host".to_string(), json!("127.0.0.1"));
    let admin_port = as_i64_strict(admin.get("port"), 8768)?;
    admin.insert("port".to_string(), json!(admin_port));

    let server = obj
        .entry("server")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("server must be an object"))?;
    let raw_name = server
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let cleaned_name: String = raw_name
        .chars()
        .filter(|c| !matches!(*c, '\r' | '\n' | '\t') && (*c as u32) >= 32)
        .take(64)
        .collect();
    server.insert("name".to_string(), json!(cleaned_name));
    let server_port = as_i64_strict(server.get("port"), 8767)?;
    server.insert("port".to_string(), json!(server_port));
    server.insert(
        "sync_command_soft_timeout".to_string(),
        json!(as_clamped_i64(
            server.get("sync_command_soft_timeout"),
            12,
            1,
            60
        )),
    );
    server.insert(
        "max_concurrent_jobs".to_string(),
        json!(as_clamped_i64(server.get("max_concurrent_jobs"), 8, 1, 64)),
    );
    server.insert(
        "max_job_log_bytes".to_string(),
        json!(as_clamped_i64(
            server.get("max_job_log_bytes"),
            5_242_880,
            65_536,
            52_428_800
        )),
    );
    server.insert(
        "max_write_bytes".to_string(),
        json!(as_clamped_i64(
            server.get("max_write_bytes"),
            10_485_760,
            65_536,
            52_428_800
        )),
    );

    let tunnel = obj
        .entry("tunnel")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("tunnel must be an object"))?;
    let target_port = as_i64_strict(tunnel.get("target_port"), server_port)?;
    tunnel.insert("target_port".to_string(), json!(target_port));
    if admin_port == server_port || admin_port == target_port {
        bail!("admin.port ({admin_port}) cannot match server.port ({server_port}) or tunnel.target_port ({target_port})");
    }
    let tmode = tunnel
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("tailscale")
        .to_lowercase();
    let tmode = match tmode.as_str() {
        "tailscale" | "cloudflare" | "none" => tmode,
        _ => "tailscale".to_string(),
    };
    tunnel.insert("mode".to_string(), json!(tmode));
    let texpose = tunnel
        .get("expose")
        .and_then(|v| v.as_str())
        .unwrap_or("public")
        .to_lowercase();
    let texpose = match texpose.as_str() {
        "public" | "private" => texpose,
        _ => "public".to_string(),
    };
    tunnel.insert("expose".to_string(), json!(texpose));
    let https_port = as_i64_strict(tunnel.get("https_port"), 443)?;
    if !matches!(https_port, 443 | 8443 | 10000) {
        bail!("tunnel.https_port must be 443, 8443, or 10000 (got {https_port})");
    }
    tunnel.insert("https_port".to_string(), json!(https_port));
    let force_ow = tunnel
        .get("force_overwrite")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    tunnel.insert("force_overwrite".to_string(), json!(force_ow));

    let auth = obj
        .entry("auth")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("auth must be an object"))?;
    let auth_mode = auth
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("oauth")
        .trim()
        .to_lowercase();
    let auth_mode = if auth_mode == "token" {
        "token"
    } else {
        "oauth"
    };
    auth.insert("mode".to_string(), json!(auth_mode));
    let pub_base = auth
        .get("public_base_url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .trim_end_matches('/')
        .to_string();
    auth.insert("public_base_url".to_string(), json!(pub_base));
    auth.insert(
        "oauth_access_ttl_seconds".to_string(),
        json!(as_clamped_i64(
            auth.get("oauth_access_ttl_seconds"),
            3600,
            300,
            86_400
        )),
    );
    auth.insert(
        "oauth_refresh_ttl_seconds".to_string(),
        json!(as_clamped_i64(
            auth.get("oauth_refresh_ttl_seconds"),
            2_592_000,
            3600,
            365 * 86_400
        )),
    );
    auth.insert(
        "oauth_refresh_grace_seconds".to_string(),
        json!(as_clamped_i64(
            auth.get("oauth_refresh_grace_seconds"),
            60,
            0,
            300
        )),
    );
    let rotate = auth
        .get("oauth_rotate_refresh_tokens")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    auth.insert("oauth_rotate_refresh_tokens".to_string(), json!(rotate));
    let allowed_hosts: Vec<Value> = auth
        .get("oauth_allowed_redirect_hosts")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .map(Value::String)
                .collect()
        })
        .unwrap_or_default();
    auth.insert(
        "oauth_allowed_redirect_hosts".to_string(),
        Value::Array(allowed_hosts),
    );

    let sec = obj
        .entry("security")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("security must be an object"))?;
    let scope = sec
        .entry("access_scope")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("security.access_scope must be an object"))?;
    let smode = scope
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or("project")
        .to_lowercase();
    let smode = match smode.as_str() {
        "full" | "project" | "app" | "combined" => smode,
        _ => "project".to_string(),
    };
    scope.insert("mode".to_string(), json!(smode));

    let feat = obj
        .entry("features")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("features must be an object"))?;
    let cleaned_tpl: Map<String, Value> = feat
        .get("template_placeholders")
        .and_then(|v| v.as_object())
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), Value::String(s.to_string()))))
                .collect()
        })
        .unwrap_or_default();
    feat.insert(
        "template_placeholders".to_string(),
        Value::Object(cleaned_tpl),
    );

    Ok(())
}

fn timestamp_compact() -> String {
    Zoned::now().strftime("%Y%m%d_%H%M%S").to_string()
}

fn iso_now() -> String {
    Zoned::now().strftime("%Y-%m-%dT%H:%M:%S").to_string()
}

fn atomic_write_json(path: &Path, val: &Value) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let text = format!("{}\n", serde_json::to_string_pretty(val)?);
    fs::write(&tmp, text.as_bytes())?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn enter_safe_recovery_mode(src: &Path, err: &str) -> Value {
    let ts = timestamp_compact();
    let corrupt_path = src.with_file_name(format!("config.json.corrupt.{ts}"));
    if src.is_file() {
        let _ = fs::copy(src, &corrupt_path);
    }
    let mut safe = default_config();
    safe["_recovery_mode"] = json!(true);
    safe["_recovery_error"] = json!(err);
    safe["_recovery_corrupt_path"] = json!(corrupt_path.to_string_lossy().into_owned());
    safe["_recovery_timestamp"] = json!(iso_now());
    safe["security"]["default_policy"] = json!("deny");
    safe["security"]["require_approval"] = json!(true);
    safe["security"]["tool_policy"] = json!({});
    safe["security"]["access_scope"] = json!({
        "mode": "project",
        "allowed_projects": [],
        "allowed_apps": [],
        "restrict_global_gui": true
    });
    safe["tunnel"]["mode"] = json!("none");
    safe["admin"]["enabled"] = json!(false);
    safe
}

fn additive_merge_list(existing: Option<&Value>, defaults: Option<&Value>) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for src in [existing, defaults].into_iter().flatten() {
        if let Some(arr) = src.as_array() {
            for item in arr {
                let key = item.to_string();
                if seen.insert(key) {
                    out.push(item.clone());
                }
            }
        }
    }
    out
}

fn apply_defaults_with_report(
    base: &mut Value,
    defaults: &Value,
    prefix: &str,
    added: &mut Vec<String>,
) {
    if let (Some(bo), Some(df)) = (base.as_object_mut(), defaults.as_object()) {
        for (k, dv) in df {
            let path = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            if let Some(bv) = bo.get_mut(k) {
                if bv.is_object() && dv.is_object() {
                    apply_defaults_with_report(bv, dv, &path, added);
                }
            } else {
                bo.insert(k.clone(), dv.clone());
                added.push(path);
            }
        }
    }
}

fn migrate_v1_to_v2(raw: &Value, src: &Path, create_backup: bool) -> (Value, Value) {
    let defaults = default_config();
    let mut merged = raw.clone();
    let mut backup_path = String::new();
    if create_backup && src.is_file() {
        let bp = src.with_file_name(format!("config.json.backup_v1_{}", timestamp_compact()));
        if fs::copy(src, &bp).is_ok() {
            backup_path = bp.to_string_lossy().into_owned();
        }
    }

    let mut added_defaults = Vec::new();
    apply_defaults_with_report(&mut merged, &defaults, "", &mut added_defaults);

    // Strip derived keys
    for section in ["auth", "admin"] {
        if let Some(obj) = merged.get_mut(section).and_then(|v| v.as_object_mut()) {
            obj.remove("token_present");
        }
    }

    // Additive merge for denylists
    let path_deny = additive_merge_list(
        raw.pointer("/security/path_denylist"),
        defaults.pointer("/security/path_denylist"),
    );
    let cmd_deny = additive_merge_list(
        raw.pointer("/security/command_denylist_regex"),
        defaults.pointer("/security/command_denylist_regex"),
    );

    merged["security"]["path_denylist"] = Value::Array(path_deny);
    merged["security"]["command_denylist_regex"] = Value::Array(cmd_deny);
    merged["security"]["default_policy"] = json!("deny");
    merged["security"]["require_approval"] = json!(true);
    merged["security"]["access_scope"] = json!({
        "mode": "project",
        "allowed_projects": [],
        "allowed_apps": [],
        "restrict_global_gui": true
    });
    merged["version"] = json!(SCHEMA_VERSION);
    let _ = validate(&mut merged);

    let report = json!({
        "from_version": raw.get("version").and_then(|v| v.as_i64()).unwrap_or(1),
        "to_version": SCHEMA_VERSION,
        "requires_consent": true,
        "added_defaults": added_defaults,
        "backup_path": backup_path,
        "security_changes": [
            "security.default_policy forced to 'deny'",
            "security.require_approval forced to true",
            "security.access_scope reset to fail-closed 'project' mode with empty allowed_projects/allowed_apps",
            "security.path_denylist and security.command_denylist_regex additively merged with v2 defaults"
        ]
    });
    (merged, report)
}

fn read_utf8_strip_bom(path: &Path) -> std::io::Result<String> {
    let text = fs::read_to_string(path)?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(&text).to_string())
}

pub fn load_from(base: &Path, force: bool) -> Value {
    let path = config_file(base);
    let mtime = fs::metadata(&path).ok().and_then(|m| m.modified().ok());
    if !force {
        let guard = CONFIG_LOCK.read();
        if guard.cached_base.as_deref() == Some(base)
            && guard.cached_mtime == mtime
            && let Some(data) = &guard.cached_data
        {
            return data.clone();
        }
    }

    let mut raw = if path.is_file() {
        match read_utf8_strip_bom(&path) {
            Ok(txt) => match serde_json::from_str::<Value>(&txt) {
                Ok(v) if v.is_object() => v,
                Ok(_) => return enter_safe_recovery_mode(&path, "config.json root is not an object"),
                Err(e) => return enter_safe_recovery_mode(&path, &e.to_string()),
            },
            Err(e) => return enter_safe_recovery_mode(&path, &e.to_string()),
        }
    } else {
        json!({})
    };

    apply_legacy_auth_mode_default(&mut raw);
    let raw_version = raw.get("version").and_then(|v| v.as_i64()).unwrap_or(1);

    let (mut data, report, orig_for_preview) = if raw_version < SCHEMA_VERSION {
        if raw.get("_migration_declined").and_then(|v| v.as_bool()).unwrap_or(false) {
            let mut merged = merge_preserving_lists(&default_config(), &raw);
            let _ = validate(&mut merged);
            (merged, None, None)
        } else if raw.get("_migration_consent").and_then(|v| v.as_bool()).unwrap_or(false) {
            let orig = raw.get("_migration_original_v1").cloned().unwrap_or_else(|| raw.clone());
            let (mut migrated, rep) = migrate_v1_to_v2(&orig, &path, true);
            if let Some(obj) = migrated.as_object_mut() {
                obj.remove("_migration_pending");
                obj.remove("_migration_consent");
                obj.remove("_migration_declined");
                obj.remove("_migration_original_v1");
            }
            let _ = atomic_write_json(&path, &migrated);
            (migrated, Some(rep), None)
        } else {
            let orig = raw.clone();
            let (_, rep) = migrate_v1_to_v2(&orig, &path, false);
            let mut fail_closed = merge_preserving_lists(&default_config(), &raw);
            fail_closed["security"]["default_policy"] = json!("deny");
            fail_closed["security"]["require_approval"] = json!(true);
            fail_closed["security"]["access_scope"] = json!({
                "mode": "project",
                "allowed_projects": [],
                "allowed_apps": [],
                "restrict_global_gui": true
            });
            fail_closed["_migration_pending"] = json!(true);
            let _ = validate(&mut fail_closed);
            (fail_closed, Some(rep), Some(orig))
        }
    } else {
        let mut merged = merge_preserving_lists(&default_config(), &raw);
        let _ = validate(&mut merged);
        (merged, None, None)
    };

    if let Some(obj) = data.as_object_mut() {
        obj.remove("_migration_original_v1");
    }

    let mut guard = CONFIG_LOCK.write();
    guard.cached_base = Some(base.to_path_buf());
    guard.cached_mtime = fs::metadata(&path).ok().and_then(|m| m.modified().ok());
    guard.cached_data = Some(data.clone());
    guard.last_migration_report = report;
    guard.last_migration_orig = orig_for_preview;
    data
}

pub fn load(force: bool) -> Value {
    load_from(&base_dir(), force)
}

pub fn save_to(base: &Path, incoming: &Value) -> Result<Value> {
    if !incoming.is_object() {
        bail!("config payload must be a JSON object");
    }
    let mut cleaned = incoming.clone();
    for section in ["auth", "admin"] {
        if let Some(obj) = cleaned.get_mut(section).and_then(|v| v.as_object_mut()) {
            obj.remove("token_present");
        }
    }
    if let Some(obj) = cleaned.as_object_mut() {
        obj.remove("_migration_original_v1");
        obj.remove("_migration_pending");
        obj.remove("_recovery_mode");
        obj.remove("_recovery_error");
        obj.remove("_recovery_corrupt_path");
        obj.remove("_recovery_timestamp");
    }
    let mut merged = merge_preserving_lists(&default_config(), &cleaned);
    validate(&mut merged)?;
    let path = config_file(base);
    atomic_write_json(&path, &merged)?;
    let mut guard = CONFIG_LOCK.write();
    guard.cached_base = Some(base.to_path_buf());
    guard.cached_mtime = fs::metadata(&path).ok().and_then(|m| m.modified().ok());
    guard.cached_data = Some(merged.clone());
    if merged.get("version").and_then(|v| v.as_i64()).unwrap_or(1) >= SCHEMA_VERSION {
        guard.last_migration_report = None;
        guard.last_migration_orig = None;
    }
    Ok(merged)
}

pub fn save(incoming: &Value) -> Result<Value> {
    save_to(&base_dir(), incoming)
}

/// Safe patch helper used when updating a single nested key without clobbering user settings.
pub fn patch_to(base: &Path, patch: &Value) -> Result<Value> {
    let cur = load_from(base, true);
    let merged = merge_preserving_lists(&cur, patch);
    save_to(base, &merged)
}

pub fn get_value<'a>(cfg: &'a Value, dotted: &str) -> Option<&'a Value> {
    let mut cur = cfg;
    for part in dotted.split('.') {
        cur = cur.get(part)?;
    }
    Some(cur)
}

pub fn get_str(cfg: &Value, dotted: &str, default: &str) -> String {
    get_value(cfg, dotted)
        .and_then(|v| v.as_str())
        .unwrap_or(default)
        .to_string()
}

pub fn get_i64(cfg: &Value, dotted: &str, default: i64) -> i64 {
    get_value(cfg, dotted)
        .and_then(|v| v.as_i64())
        .unwrap_or(default)
}

pub fn get_bool(cfg: &Value, dotted: &str, default: bool) -> bool {
    get_value(cfg, dotted)
        .and_then(|v| v.as_bool())
        .unwrap_or(default)
}

pub fn set_value_in(base: &Path, dotted: &str, value: Value) -> Result<Value> {
    let mut cur = load_from(base, true);
    let parts: Vec<&str> = dotted.split('.').collect();
    if parts.is_empty() {
        bail!("empty config key");
    }
    let mut node = &mut cur;
    for p in &parts[..parts.len() - 1] {
        if !node.get(*p).map(|v| v.is_object()).unwrap_or(false) {
            node[*p] = json!({});
        }
        node = &mut node[*p];
    }
    node[parts[parts.len() - 1]] = value;
    save_to(base, &cur)
}

pub fn get_node_name(cfg: &Value) -> String {
    let n = get_str(cfg, "server.name", "").trim().to_string();
    if n.is_empty() {
        platform::default_server_name().to_string()
    } else {
        n
    }
}

pub fn read_token_file(base: &Path, rel: &str) -> String {
    let p = base.join(rel);
    fs::read_to_string(p)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn get_redacted_from(base: &Path, cfg: &Value) -> Value {
    let mut out = cfg.clone();
    let auth_file = get_str(cfg, "auth.token_file", "secret-token.txt");
    let admin_file = get_str(cfg, "admin.token_file", "admin-token.txt");
    let auth_present = !read_token_file(base, &auth_file).is_empty();
    let admin_present = !read_token_file(base, &admin_file).is_empty();
    if !out.get("auth").map(|v| v.is_object()).unwrap_or(false) {
        out["auth"] = json!({});
    }
    if !out.get("admin").map(|v| v.is_object()).unwrap_or(false) {
        out["admin"] = json!({});
    }
    out["auth"]["token_present"] = json!(auth_present);
    out["admin"]["token_present"] = json!(admin_present);
    out
}

pub fn get_redacted(base: &Path) -> Value {
    let c = load_from(base, false);
    get_redacted_from(base, &c)
}

pub fn get_migration_report(base: &Path) -> Option<Value> {
    let _ = load_from(base, false);
    CONFIG_LOCK.read().last_migration_report.clone()
}

pub fn is_migration_pending(base: &Path) -> bool {
    let c = load_from(base, false);
    get_bool(&c, "_migration_pending", false)
}

fn redact_preview_value(key: &str, v: &Value) -> Value {
    if SENSITIVE_KEY_RE.is_match(key) {
        return json!("[REDACTED]");
    }
    match v {
        Value::String(s) => Value::String(SENSITIVE_VAL_RE.replace_all(s, "[REDACTED]").into_owned()),
        Value::Array(arr) => Value::Array(arr.iter().map(|i| redact_preview_value("", i)).collect()),
        Value::Object(map) => {
            let mut m = Map::new();
            for (k, val) in map {
                m.insert(k.clone(), redact_preview_value(k, val));
            }
            Value::Object(m)
        }
        other => other.clone(),
    }
}

fn canonical_json_string(v: &Value) -> String {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let items: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_default(),
                        canonical_json_string(&map[k])
                    )
                })
                .collect();
            format!("{{{}}}", items.join(","))
        }
        Value::Array(arr) => {
            let items: Vec<String> = arr.iter().map(canonical_json_string).collect();
            format!("[{}]", items.join(","))
        }
        _ => serde_json::to_string(v).unwrap_or_default(),
    }
}

pub fn compute_source_fingerprint(raw: &Value) -> String {
    let mut clean = raw.clone();
    if let Some(obj) = clean.as_object_mut() {
        obj.retain(|k, _| !k.starts_with("_migration"));
    }
    let s = canonical_json_string(&clean);
    let mut hasher = Sha256::new();
    hasher.update(s.as_bytes());
    hex::encode(hasher.finalize())[..16].to_string()
}

pub fn get_migration_preview(base: &Path) -> Option<Value> {
    let path = config_file(base);
    let raw = if path.is_file() {
        let txt = read_utf8_strip_bom(&path).ok()?;
        serde_json::from_str::<Value>(&txt).ok()?
    } else {
        json!({})
    };
    let from_ver = raw.get("version").and_then(|v| v.as_i64()).unwrap_or(1);
    if from_ver >= SCHEMA_VERSION || raw.get("_migration_declined").and_then(|v| v.as_bool()).unwrap_or(false) {
        return None;
    }
    let fp = compute_source_fingerprint(&raw);
    let (migrated, _) = migrate_v1_to_v2(&raw, &path, false);

    let mut changed = Vec::new();
    let mut preserved = Vec::new();
    let mut added = Vec::new();
    let mut removed = Vec::new();

    for key in [
        "security.default_policy",
        "security.require_approval",
        "security.access_scope",
        "security.path_denylist",
        "security.command_denylist_regex",
        "auth.mode",
        "server.port",
        "admin.port",
        "tunnel.mode",
    ] {
        let old_v = get_value(&raw, key);
        let new_v = get_value(&migrated, key);
        match (old_v, new_v) {
            (Some(ov), Some(nv)) if ov != nv => {
                changed.push(json!({
                    "field": key,
                    "old": redact_preview_value(key, ov),
                    "new": redact_preview_value(key, nv),
                }));
            }
            (Some(_), Some(_)) => {
                preserved.push(json!({ "field": key, "status": "preserved" }));
            }
            (None, Some(nv)) => {
                added.push(json!({
                    "field": key,
                    "value": redact_preview_value(key, nv),
                }));
            }
            (Some(_), None) => removed.push(json!(key)),
            (None, None) => {}
        }
    }

    Some(json!({
        "from_version": from_ver,
        "to_version": SCHEMA_VERSION,
        "source_fingerprint": fp,
        "changed": changed,
        "preserved": preserved,
        "added": added,
        "removed": removed,
        "security_impact": [
            "Default tool policy switches to fail-closed 'deny'.",
            "Approval prompt requirement is enabled for mutating/destructive tools.",
            "Access scope switches to 'project' mode until allowed folders are configured."
        ],
        "backup_info": format!("config.json.backup_v1_{} will be created before applying migration.", timestamp_compact()),
    }))
}

pub fn apply_migration_consent(
    base: &Path,
    action: &str,
    preview_fingerprint: Option<&str>,
) -> Result<Value> {
    let path = config_file(base);
    let mut raw = if path.is_file() {
        let txt = read_utf8_strip_bom(&path)?;
        serde_json::from_str::<Value>(&txt)?
    } else {
        json!({})
    };
    let from_ver = raw.get("version").and_then(|v| v.as_i64()).unwrap_or(1);
    if from_ver >= SCHEMA_VERSION {
        bail!("no pending migration");
    }
    if let Some(expected) = preview_fingerprint {
        let current = compute_source_fingerprint(&raw);
        if !expected.is_empty() && expected != current {
            bail!("stale_preview");
        }
    }
    match action {
        "accept" => {
            raw["_migration_consent"] = json!(true);
            raw["_migration_declined"] = json!(false);
            atomic_write_json(&path, &raw)?;
            let _ = load_from(base, true);
            Ok(json!({
                "ok": true,
                "action": "accepted",
                "message": "Configuration migrated to v2 with backup."
            }))
        }
        "decline" => {
            raw["_migration_declined"] = json!(true);
            raw["_migration_consent"] = json!(false);
            atomic_write_json(&path, &raw)?;
            let _ = load_from(base, true);
            Ok(json!({
                "ok": true,
                "action": "declined",
                "message": "Migration declined; keeping v1 config."
            }))
        }
        _ => bail!("invalid action: expected 'accept' or 'decline'"),
    }
}

pub fn reset_defaults(base: &Path) -> Result<Value> {
    let def = default_config();
    save_to(base, &def)
}

pub const RESTART_REQUIRED_PATHS: &[&str] = &[
    "server.name",
    "server.host",
    "server.port",
    "tunnel.mode",
    "tunnel.target_port",
    "tunnel.https_port",
    "tunnel.force_overwrite",
    "auth.mode",
    "auth.public_base_url",
    "admin.enabled",
    "admin.port",
];

pub fn diff_restart_keys(old_cfg: &Value, new_cfg: &Value) -> Vec<String> {
    RESTART_REQUIRED_PATHS
        .iter()
        .filter(|path| get_value(old_cfg, path) != get_value(new_cfg, path))
        .map(|s| (*s).to_string())
        .collect()
}

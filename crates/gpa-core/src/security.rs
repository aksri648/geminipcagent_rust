use crate::config;
use crate::file_io;
use crate::platform;
use crate::tool_registry::{RiskTier, ScopeKind, ToolRegistry};
use anyhow::{Result, bail};
use hmac::{Hmac, KeyInit, Mac};
use jiff::Zoned;
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{Map, Value, json};
use sha1_smol::Sha1;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

pub const MAX_UNDO_SNAPSHOT_BYTES: u64 = 50 * 1024 * 1024;

pub const HARD_PROTECTED_FILENAMES: &[&str] = &[
    "secret-token.txt",
    "admin-token.txt",
    "admin-totp.txt",
    "oauth_store.json",
    "oauth-password.txt",
];

const CANONICAL_PROTECTED_RELATIVE: &[&str] = &[
    "config.json",
    "config.example.json",
    "tasks.json",
    "profiles.json",
    "prompts.json",
    "templates.json",
    "secret-token.txt",
    "admin-token.txt",
    "admin-totp.txt",
    "oauth_store.json",
    "oauth-password.txt",
    "agent_rules.md",
    "gemini.md",
    "public-url.txt",
    "approvals/pending.json",
    "approvals/pending.json.tmp",
    "undo/index.json",
    "logs/actions.log",
    "logs/watchdog.log",
    "logs/server.out.log",
    "logs/server.err.log",
    "logs/admin.out.log",
    "logs/admin.err.log",
    "logs/tunnel.log",
    "logs/tunnel.err.log",
    "logs/jobs.json",
];

const SECRET_FILE_PATTERNS: &[&str] = &[
    r"(?i)^\.env$",
    r"(?i)^\.env\.local$",
    r"(?i)^\.env\.[^.]+\.local$",
    r"(?i)^.*\.pem$",
    r"(?i)^.*\.key$",
    r"(?i)^.*\.crt$",
    r"(?i)^.*\.cert$",
    r"(?i)^.*\.pfx$",
    r"(?i)^.*\.p12$",
    r"(?i)^id_rsa$",
    r"(?i)^id_ed25519$",
    r"(?i)^id_ecdsa$",
    r"(?i)^.*\.kdbx$",
    r"(?i)^.*\.1password$",
    r"(?i)^.*\.bitwarden$",
    r"(?i)^credentials$",
    r"(?i)^credential$",
    r"(?i)^secrets$",
    r"(?i)^secret$",
];

const DANGEROUS_PATH_SEGMENTS: &[&str] = &[
    "..",
    "$recycle.bin",
    "recycler",
    "system volume information",
    "appdata",
    "localappdata",
    "programdata",
    "windows",
    "system32",
    "syswow64",
    "boot",
    "efi",
    "recovery",
];

const SECRET_VALUE_PATTERNS: &[(&str, &str)] = &[
    (
        "private key block",
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)?",
    ),
    (
        "GitHub token",
        r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b",
    ),
    (
        "GitHub fine-grained token",
        r"\bgithub_pat_[A-Za-z0-9_]{22,}\b",
    ),
    ("Google API key", r"\bAIza[0-9A-Za-z\-_]{30,}\b"),
    (
        "OpenAI-style API key",
        r"\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20,})\b",
    ),
];

static SECRET_FILE_RES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    SECRET_FILE_PATTERNS
        .iter()
        .map(|p| Regex::new(p).unwrap())
        .collect()
});

static SECRET_VAL_RES: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    SECRET_VALUE_PATTERNS
        .iter()
        .map(|(lbl, p)| (*lbl, Regex::new(p).unwrap()))
        .collect()
});

static PARENT_TRAV_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(^|[\\/])(\.\.)([\\/]|$)").unwrap());
static DRIVE_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b([a-z]:[\\/][^\s"'`;|&)]*)"#).unwrap());
static CD_PARENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:cd|sl|set-location|pushd)\s+\.{2}").unwrap());
static HOME_VAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(\$home\b|\$env:userprofile\b|%userprofile%|\$\{home\})").unwrap());
static POSIX_ABS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?:^|[\s"'=<>])(/(?:[^\s"'`;|&)>]+))"#).unwrap());

static FILE_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
static RATE_TIMESTAMPS: LazyLock<Mutex<VecDeque<f64>>> =
    LazyLock::new(|| Mutex::new(VecDeque::new()));

pub fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub fn iso_now() -> String {
    Zoned::now().strftime("%Y-%m-%dT%H:%M:%S").to_string()
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub fn is_hidden_secret_name(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    HARD_PROTECTED_FILENAMES.contains(&low.as_str())
}

pub fn logs_dir(base: &Path) -> PathBuf {
    base.join("logs")
}

pub fn action_log_path(base: &Path) -> PathBuf {
    logs_dir(base).join("actions.log")
}

pub fn approvals_file(base: &Path) -> PathBuf {
    base.join("approvals").join("pending.json")
}

pub fn undo_dir(base: &Path) -> PathBuf {
    base.join("undo")
}

pub fn undo_index_file(base: &Path) -> PathBuf {
    undo_dir(base).join("index.json")
}

pub fn totp_file(base: &Path) -> PathBuf {
    base.join("admin-totp.txt")
}

pub fn read_json_retry(path: &Path, default: Value) -> Value {
    for _ in 0..6 {
        if !path.is_file() {
            return default;
        }
        match fs::read_to_string(path) {
            Ok(txt) => {
                if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                    return v;
                }
            }
            Err(_) => {}
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    default
}

pub fn write_json_atomic(path: &Path, data: &Value) -> Result<()> {
    let _guard = FILE_LOCK.lock();
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "data.json".to_string());
    let nonce: u64 = rand::random();
    let tmp = parent.join(format!(".{fname}.{}.{nonce:016x}.tmp", std::process::id()));
    let payload = format!("{}\n", serde_json::to_string_pretty(data)?);
    let mut last_err = None;
    for _ in 0..8 {
        if let Err(e) = fs::write(&tmp, payload.as_bytes()) {
            last_err = Some(e);
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        match fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(last_err
        .map(anyhow::Error::from)
        .unwrap_or_else(|| anyhow::anyhow!("atomic write failed")))
}

pub fn audit_log(base: &Path, action: &str, detail: &str) {
    let lp = action_log_path(base);
    if let Some(par) = lp.parent() {
        let _ = fs::create_dir_all(par);
    }
    if let Ok(mut fh) = OpenOptions::new().create(true).append(true).open(&lp) {
        let line = format!("[{}] {} :: {}\n", iso_now(), action, detail);
        let _ = fh.write_all(line.as_bytes());
    }
}

pub fn active_agent_secrets(base: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(v) = std::env::var("GEMINI_AGENT_TOKEN") {
        let s = v.trim().to_string();
        if s.len() >= 8 {
            out.push(s);
        }
    }
    for name in HARD_PROTECTED_FILENAMES {
        if name.ends_with(".json") {
            continue;
        }
        let p = base.join(name);
        if let Ok(txt) = fs::read_to_string(p) {
            let s = txt.trim().to_string();
            if s.len() >= 8 && !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

pub fn detect_secret_reason(base: &Path, text: &str) -> Option<String> {
    if text.is_empty() {
        return None;
    }
    for sec in active_agent_secrets(base) {
        if text.contains(&sec) {
            return Some("active agent secret/token".to_string());
        }
    }
    for (lbl, re) in SECRET_VAL_RES.iter() {
        if re.is_match(text) {
            return Some((*lbl).to_string());
        }
    }
    None
}

pub fn sanitize_output(base: &Path, text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut out = text.to_string();
    for sec in active_agent_secrets(base) {
        if out.contains(&sec) {
            out = out.replace(&sec, "[REDACTED]");
        }
    }
    for (_, re) in SECRET_VAL_RES.iter() {
        out = re.replace_all(&out, "[REDACTED]").into_owned();
    }
    out
}

pub fn expand_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    if trimmed == "~"
        && let Some(home) = dirs::home_dir()
    {
        return home;
    }
    PathBuf::from(trimmed)
}

pub fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(c) => out.push(c),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

pub fn is_within(target: &Path, parent: &Path) -> bool {
    let t_str = norm_case_str(target);
    let p_str = norm_case_str(parent);
    let p_trim = p_str.trim_end_matches(['/', '\\']);
    if t_str == p_trim {
        return true;
    }
    let sep = if cfg!(windows) { '\\' } else { '/' };
    let prefix = if p_trim.is_empty() {
        sep.to_string()
    } else {
        format!("{p_trim}{sep}")
    };
    t_str.starts_with(&prefix)
}

fn strip_windows_verbatim(p: &Path) -> PathBuf {
    if !cfg!(windows) {
        return p.to_path_buf();
    }
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

pub fn canonicalize_clean(p: &Path) -> std::io::Result<PathBuf> {
    fs::canonicalize(p).map(|c| strip_windows_verbatim(&c))
}

fn norm_case_str(p: &Path) -> String {
    let s = strip_windows_verbatim(p).to_string_lossy().into_owned();
    if cfg!(windows) {
        s.replace('/', "\\").to_ascii_lowercase()
    } else {
        s
    }
}

fn resolve_abs_lexical(p: &Path) -> PathBuf {
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    };
    lexical_normalize(&joined)
}

/// Checks every prefix for symlinks / broken symlinks / Windows reparse points / ADS.
pub fn resolve_final_path(raw: &Path) -> (PathBuf, bool, String) {
    let target = resolve_abs_lexical(raw);
    let mut suspicious = false;
    let mut reason = String::new();

    #[cfg(windows)]
    if let Some(name) = target.file_name().map(|s| s.to_string_lossy())
        && name.contains(':')
    {
        suspicious = true;
        reason = "alternate data stream detected".to_string();
    }

    let mut cur = PathBuf::new();
    for comp in target.components() {
        cur.push(comp.as_os_str());
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    suspicious = true;
                    reason = format!("symlink at {}", cur.display());
                    break;
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if meta.file_attributes() & 0x0000_0400 != 0 {
                        suspicious = true;
                        reason = format!("reparse point/junction at {}", cur.display());
                        break;
                    }
                }
                if fs::metadata(&cur).is_err() {
                    suspicious = true;
                    reason = format!("broken symlink or unreachable target at {}", cur.display());
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Non-existent suffix is fine (e.g. creating a new file)
                break;
            }
            Err(e) => {
                suspicious = true;
                reason = format!("cannot lstat {}: {e}", cur.display());
                break;
            }
        }
    }

    let resolved = canonicalize_clean(&target).unwrap_or_else(|_| {
        // Resolve deepest existing ancestor
        let mut anc = target.clone();
        let mut tail = Vec::new();
        while !anc.exists() {
            if let Some(name) = anc.file_name() {
                tail.push(name.to_os_string());
            } else {
                break;
            }
            if !anc.pop() {
                break;
            }
        }
        let mut base = canonicalize_clean(&anc).unwrap_or(anc);
        for seg in tail.into_iter().rev() {
            base.push(seg);
        }
        lexical_normalize(&base)
    });

    let has_win_short_name = cfg!(windows)
        && target
            .components()
            .any(|c| c.as_os_str().to_string_lossy().contains('~'));
    if !suspicious && !has_win_short_name && norm_case_str(&resolved) != norm_case_str(&target) {
        suspicious = true;
        reason = "resolved path differs from lexical path".to_string();
    }

    (resolved, suspicious, reason)
}

fn check_memory_vault_confinement(
    base: &Path,
    target: &Path,
    cfg_val: &Value,
    tool_name: &str,
) -> (bool, String) {
    let mem_file = config::get_str(cfg_val, "features.memory_file", "memory.md");
    if !mem_file.trim().is_empty() {
        let mem_p = expand_path(&mem_file);
        let mem_abs = resolve_abs_lexical(&if mem_p.is_absolute() {
            mem_p
        } else {
            base.join(mem_p)
        });
        if matches!(tool_name, "memory_read" | "memory_write") {
            let ext = target
                .extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if !matches!(ext.as_str(), "md" | "markdown" | "txt") {
                return (
                    false,
                    "Memory file access restricted to .md, .markdown, or .txt".to_string(),
                );
            }
        }
        let _ = mem_abs;
    }

    let vault = config::get_str(cfg_val, "features.obsidian_vault_dir", "");
    if !vault.trim().is_empty() {
        let vp = resolve_abs_lexical(&expand_path(&vault));
        let base_abs = canonicalize_clean(base).unwrap_or_else(|_| resolve_abs_lexical(base));
        if (is_within(&vp, &base_abs) || is_within(&base_abs, &vp)) && !tool_name.is_empty() {
            return (
                false,
                "Configured obsidian_vault_dir must not overlap the agent base directory."
                    .to_string(),
            );
        }
    }
    let _ = target;
    (true, String::new())
}

pub fn check_path_access(
    base: &Path,
    raw_path: &str,
    tool_name: &str,
    cfg_val: &Value,
) -> (bool, String) {
    if raw_path.trim().is_empty() {
        return (false, "Path is empty.".to_string());
    }
    if PARENT_TRAV_RE.is_match(raw_path) {
        return (false, format!("Blocked parent traversal in path: {raw_path}"));
    }

    let expanded = expand_path(raw_path);
    let lexical = resolve_abs_lexical(&expanded);
    let (resolved, is_suspicious, susp_reason) = resolve_final_path(&expanded);

    // Layer 3a: symlink / junction / ADS containment
    if is_suspicious {
        let canonical_strict = canonicalize_clean(&expanded);
        let Ok(real_target) = canonical_strict else {
            return (
                false,
                format!("Blocked suspicious path ({susp_reason}): broken or unreachable symlink/junction"),
            );
        };
        let projects = cfg_val
            .pointer("/security/access_scope/allowed_projects")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if projects.is_empty() {
            return (
                false,
                format!("Blocked symlink/junction/reparse path ({susp_reason}) with no allowed_projects configured."),
            );
        }
        let within_proj = projects.iter().filter_map(|v| v.as_str()).any(|p| {
            let pp = canonicalize_clean(&expand_path(p)).unwrap_or_else(|_| resolve_abs_lexical(&expand_path(p)));
            is_within(&real_target, &pp)
        });
        if !within_proj {
            return (
                false,
                format!(
                    "Blocked symlink/junction escape ({susp_reason}): {} is outside allowed_projects",
                    real_target.display()
                ),
            );
        }
    }

    let base_abs = canonicalize_clean(base).unwrap_or_else(|_| resolve_abs_lexical(base));
    let target = resolved;

    // Layer 1: canonical protected files under base_dir (case- & verbatim-safe on Windows)
    if is_within(&target, &base_abs) {
        let t_norm = norm_case_str(&target).replace('\\', "/");
        let b_norm = norm_case_str(&base_abs)
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_string();
        let rel_posix = t_norm
            .strip_prefix(&b_norm)
            .map(|s| s.trim_start_matches('/').to_string())
            .unwrap_or_default();
        if CANONICAL_PROTECTED_RELATIVE.contains(&rel_posix.as_str()) {
            return (
                false,
                format!("Blocked access to protected agent file: {rel_posix}"),
            );
        }
        if let Some(first) = rel_posix.split('/').next()
            && matches!(first, "approvals" | "undo" | "logs")
        {
            return (
                false,
                format!("Blocked access to protected agent directory: {first}/"),
            );
        }
    }

    let fname = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if is_hidden_secret_name(&fname) {
        return (
            false,
            format!("Blocked access to hard-protected secret file: {fname}"),
        );
    }

    // Layer 2: secret filename patterns & sensitive parent dirs anywhere on FS
    for re in SECRET_FILE_RES.iter() {
        if re.is_match(&fname) {
            return (
                false,
                format!("Blocked access to sensitive secret file pattern: {fname}"),
            );
        }
    }
    for comp in target.components() {
        let part = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        if matches!(
            part.as_str(),
            ".ssh" | ".gnupg" | ".aws" | ".config" | "credentials"
        ) {
            return (
                false,
                format!("Blocked access inside sensitive directory segment: {part}"),
            );
        }
    }

    // Layer 3b: dangerous path segments (with temp dir exemption on lexical check only)
    let tmp_dir = canonicalize_clean(&std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
    let in_tmp = is_within(&target, &tmp_dir);
    for comp in lexical.components() {
        let seg = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        if DANGEROUS_PATH_SEGMENTS.contains(&seg.as_str()) {
            if in_tmp && matches!(seg.as_str(), "appdata" | "localappdata" | "temp" | "tmp") {
                continue;
            }
            return (false, format!("Blocked dangerous path segment: {seg}"));
        }
    }
    for comp in target.components() {
        let seg = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        if DANGEROUS_PATH_SEGMENTS.contains(&seg.as_str()) {
            if in_tmp && matches!(seg.as_str(), "appdata" | "localappdata" | "temp" | "tmp") {
                continue;
            }
            return (false, format!("Blocked dangerous resolved path segment: {seg}"));
        }
    }

    // Protect base_dir protected entries & denylist from destructive ancestor delete/move
    if matches!(tool_name, "delete_path" | "move_path") {
        for prot in CANONICAL_PROTECTED_RELATIVE {
            let pp = base_abs.join(prot);
            if pp.exists() && is_within(&pp, &target) {
                return (
                    false,
                    format!("Refusing {tool_name} because target contains protected file: {prot}"),
                );
            }
        }
        if let Some(deny) = cfg_val
            .pointer("/security/path_denylist")
            .and_then(|v| v.as_array())
        {
            for item in deny.iter().filter_map(|v| v.as_str()) {
                let p = Path::new(item);
                if p.is_absolute() && p.exists() && is_within(p, &target) {
                    return (
                        false,
                        format!("Refusing {tool_name} because target contains denied path: {item}"),
                    );
                }
            }
        }
    }

    // Memory / Vault confinement check
    let (ok_mv, msg_mv) = check_memory_vault_confinement(base, &target, cfg_val, tool_name);
    if !ok_mv {
        return (false, msg_mv);
    }

    // Config path_denylist
    if let Some(deny) = cfg_val
        .pointer("/security/path_denylist")
        .and_then(|v| v.as_array())
    {
        for item in deny.iter().filter_map(|v| v.as_str()) {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let p = Path::new(trimmed);
            if p.is_absolute() {
                let dp = resolve_abs_lexical(p);
                if is_within(&target, &dp) {
                    return (false, format!("Path is in path_denylist: {trimmed}"));
                }
            } else {
                let needle = trimmed.trim_matches(['/', '\\']).to_ascii_lowercase();
                let matches_part = target.components().any(|c| {
                    c.as_os_str().to_string_lossy().to_ascii_lowercase() == needle
                });
                if matches_part || fname.to_ascii_lowercase() == needle {
                    return (false, format!("Path matches denylist entry: {trimmed}"));
                }
            }
        }
    }

    // Config path_allowlist (when non-empty)
    if let Some(allow) = cfg_val
        .pointer("/security/path_allowlist")
        .and_then(|v| v.as_array())
        && !allow.is_empty()
    {
        let ok = allow.iter().filter_map(|v| v.as_str()).any(|root| {
            let rp = resolve_abs_lexical(&expand_path(root));
            is_within(&target, &rp)
        });
        if !ok {
            return (
                false,
                format!("Path {} is outside configured path_allowlist.", target.display()),
            );
        }
    }

    (true, String::new())
}

pub fn effective_policy(tool_name: &str, cfg_val: &Value) -> String {
    let Some(spec) = ToolRegistry::get(tool_name) else {
        return "deny".to_string(); // fail-closed
    };
    let sec = cfg_val.get("security");
    if let Some(pol) = sec
        .and_then(|s| s.get("tool_policy"))
        .and_then(|tp| tp.get(tool_name))
        .and_then(|v| v.as_str())
    {
        let p = pol.to_ascii_lowercase();
        if matches!(p.as_str(), "allow" | "ask" | "deny") {
            return p;
        }
    }
    let default_pol = sec
        .and_then(|s| s.get("default_policy"))
        .and_then(|v| v.as_str())
        .unwrap_or("deny")
        .to_ascii_lowercase();
    let default_pol = match default_pol.as_str() {
        "allow" | "ask" | "deny" => default_pol,
        _ => "deny".to_string(),
    };
    if spec.risk_tier == RiskTier::ReadOnly {
        return default_pol;
    }
    if spec.source == "external_mcp" {
        return "deny".to_string();
    }
    let require_apr = sec
        .and_then(|s| s.get("require_approval"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    if require_apr && default_pol == "allow" {
        return "ask".to_string();
    }
    default_pol
}

pub fn app_is_allowed(candidate: &str, allowed_apps: &[String]) -> bool {
    let cand_low = candidate.trim().to_ascii_lowercase();
    if cand_low.is_empty() {
        return false;
    }
    let cand_stem = Path::new(&cand_low)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| cand_low.clone());

    let alias_groups: &[&[&str]] = &[
        &["code", "vscode", "visual studio code"],
        &["chrome", "google chrome", "chromium"],
        &["edge", "msedge", "microsoft edge"],
        &["notepad"],
        &["obsidian"],
        &["explorer"],
        &["word", "winword"],
        &["excel"],
        &["powerpoint", "powerpnt"],
        &[
            "windowsterminal",
            "terminal",
            "powershell",
            "pwsh",
            "cmd",
            "bash",
            "gnome-terminal",
            "konsole",
            "xfce4-terminal",
            "alacritty",
            "kitty",
        ],
    ];

    let mut tokens: Vec<String> = Vec::new();
    for raw in allowed_apps {
        let a = raw.trim().to_ascii_lowercase();
        if a.is_empty() {
            continue;
        }
        tokens.push(a.clone());
        for grp in alias_groups {
            if grp.iter().any(|g| *g == a || a.contains(g)) {
                for g in *grp {
                    tokens.push((*g).to_string());
                }
            }
        }
    }
    tokens.iter().any(|t| cand_stem == *t || cand_low.contains(t.as_str()))
}

pub fn command_stays_in_projects(command: &str, allowed_projects: &[String]) -> (bool, String) {
    let norm_projects: Vec<PathBuf> = allowed_projects
        .iter()
        .map(|p| resolve_abs_lexical(&expand_path(p)))
        .collect();
    if norm_projects.is_empty() {
        return (false, "No allowed_projects configured.".to_string());
    }
    if CD_PARENT_RE.is_match(command) {
        return (false, "Command attempts parent traversal with cd/pushd/set-location ..".to_string());
    }
    if PARENT_TRAV_RE.is_match(command) {
        return (false, "Command contains '..' parent traversal segment.".to_string());
    }
    if HOME_VAR_RE.is_match(command) {
        return (false, "Command references home directory variable outside project scope.".to_string());
    }

    // Windows drive paths
    for cap in DRIVE_PATH_RE.captures_iter(command) {
        let raw_p = cap[1].trim_end_matches(['"', '\'', ',', ';']);
        let tp = resolve_abs_lexical(Path::new(raw_p));
        if !norm_projects.iter().any(|root| is_within(&tp, root)) {
            return (
                false,
                format!("Command references path outside allowed_projects: {raw_p}"),
            );
        }
    }

    // POSIX paths & tilde
    if !cfg!(windows) {
        if command.contains("~/") || command.ends_with('~') || command.contains(" ~ ") {
            return (false, "Command references home directory '~' outside project scope.".to_string());
        }
        for cap in POSIX_ABS_RE.captures_iter(command) {
            let candidate = cap[1].trim_end_matches(['"', '\'', ',', ';']);
            if candidate == "/dev/null" || candidate.starts_with("//") {
                continue;
            }
            // Skip URL path portion right after scheme://host
            let start = cap.get(1).map(|m| m.start()).unwrap_or(0);
            if start >= 2 && &command[start.saturating_sub(2)..start] == ":/" {
                continue;
            }
            let prefix = &command[..start];
            if prefix.contains("://") {
                // Skip if part of a URL token without whitespace between :// and start
                let last_ws = prefix.rfind(|c: char| c.is_whitespace() || c == '"' || c == '\'').map(|i| i + 1).unwrap_or(0);
                if prefix[last_ws..].contains("://") {
                    continue;
                }
            }
            let tp = resolve_abs_lexical(Path::new(candidate));
            if !norm_projects.iter().any(|root| is_within(&tp, root)) {
                return (
                    false,
                    format!("Command references path outside allowed_projects: {candidate}"),
                );
            }
        }
    }
    (true, String::new())
}

pub fn check_access_scope(
    tool_name: &str,
    args: &mut Map<String, Value>,
    cfg_val: &Value,
) -> (bool, String) {
    let scope = cfg_val.pointer("/security/access_scope");
    let raw_mode = scope
        .and_then(|s| s.get("mode"))
        .and_then(|v| v.as_str())
        .unwrap_or("project")
        .to_ascii_lowercase();
    let mode = match raw_mode.as_str() {
        "full" | "project" | "app" | "combined" => raw_mode,
        _ => "project".to_string(),
    };
    if mode == "full" {
        return (true, String::new());
    }

    let proj_active = mode == "project" || mode == "combined";
    let app_active = mode == "app" || mode == "combined";
    let restrict_gui = scope
        .and_then(|s| s.get("restrict_global_gui"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let allowed_projects: Vec<String> = scope
        .and_then(|s| s.get("allowed_projects"))
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let allowed_apps: Vec<String> = scope
        .and_then(|s| s.get("allowed_apps"))
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    // Fail-closed when active scope list is empty
    if proj_active && allowed_projects.is_empty() {
        return (
            false,
            format!("Access scope '{mode}' requires at least one folder in allowed_projects."),
        );
    }
    if app_active && allowed_apps.is_empty() {
        return (
            false,
            format!("Access scope '{mode}' requires at least one entry in allowed_apps."),
        );
    }

    // Pure metadata bypass
    if let Some(spec) = ToolRegistry::get(tool_name)
        && spec.scope_kind == ScopeKind::None
        && !matches!(tool_name, "kill_process" | "lock_screen" | "set_volume")
    {
        return (true, String::new());
    }

    // File & Git tools
    if matches!(
        tool_name,
        "read_file"
            | "write_file"
            | "write_template_file"
            | "edit_file"
            | "list_directory"
            | "search_files"
            | "delete_path"
            | "move_path"
            | "read_image"
            | "git_status"
            | "git_diff"
            | "git_branch"
            | "git_commit"
    ) {
        if mode == "app" {
            return (
                false,
                format!("Tool '{tool_name}' is blocked in 'app' access scope mode."),
            );
        }
        let fields: &[&str] = match tool_name {
            "move_path" => &["source", "destination"],
            "search_files" => &["root"],
            "git_status" | "git_diff" | "git_branch" | "git_commit" => &["repo_path"],
            _ => &["path"],
        };
        let norm_roots: Vec<PathBuf> = allowed_projects
            .iter()
            .map(|p| resolve_abs_lexical(&expand_path(p)))
            .collect();
        for f in fields {
            let raw = args
                .get(*f)
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let effective = if raw.is_empty() || raw == "." {
                args.insert((*f).to_string(), json!(allowed_projects[0]));
                allowed_projects[0].clone()
            } else {
                raw
            };
            let tp = resolve_abs_lexical(&expand_path(&effective));
            if !norm_roots.iter().any(|r| is_within(&tp, r)) {
                return (
                    false,
                    format!("Access scope denied: {f}='{effective}' is outside allowed_projects."),
                );
            }
        }
        return (true, String::new());
    }

    // Shell tools
    if matches!(tool_name, "run_command" | "start_job") {
        if mode == "app" {
            return (
                false,
                format!("Tool '{tool_name}' is blocked in 'app' access scope mode."),
            );
        }
        let raw_cwd = args
            .get("cwd")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let eff_cwd = if raw_cwd.is_empty() || raw_cwd == "." {
            args.insert("cwd".to_string(), json!(allowed_projects[0]));
            allowed_projects[0].clone()
        } else {
            raw_cwd
        };
        let norm_roots: Vec<PathBuf> = allowed_projects
            .iter()
            .map(|p| resolve_abs_lexical(&expand_path(p)))
            .collect();
        let cwd_p = resolve_abs_lexical(&expand_path(&eff_cwd));
        if !norm_roots.iter().any(|r| is_within(&cwd_p, r)) {
            return (
                false,
                format!("Access scope denied: cwd='{eff_cwd}' is outside allowed_projects."),
            );
        }
        let cmd = args
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        return command_stays_in_projects(cmd, &allowed_projects);
    }

    if tool_name == "open_application" {
        if !app_active {
            return (
                false,
                "open_application requires 'app' or 'combined' access scope mode.".to_string(),
            );
        }
        let target = args
            .get("target")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !app_is_allowed(target, &allowed_apps) {
            return (
                false,
                format!("Application '{target}' is not in allowed_apps."),
            );
        }
        return (true, String::new());
    }

    if matches!(
        tool_name,
        "focus_window"
            | "close_window"
            | "wait_for_window"
            | "resize_move_window"
            | "set_window_state"
    ) {
        if !app_active && restrict_gui {
            return (
                false,
                format!("Window tool '{tool_name}' is blocked in '{mode}' mode."),
            );
        }
        if app_active {
            let tf = args
                .get("title_filter")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !app_is_allowed(tf, &allowed_apps) {
                return (
                    false,
                    format!("Window '{tf}' is not in allowed_apps."),
                );
            }
        }
        return (true, String::new());
    }

    if matches!(tool_name, "inspect_ui" | "click_element") {
        if !app_active && restrict_gui {
            return (
                false,
                format!("UIA tool '{tool_name}' is blocked in '{mode}' mode."),
            );
        }
        if app_active {
            let wt = args
                .get("window_title")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let candidate = if wt.is_empty() {
                platform::active_window_title()
            } else {
                wt.to_string()
            };
            if !app_is_allowed(&candidate, &allowed_apps) {
                return (
                    false,
                    format!("UIA target window '{candidate}' is not in allowed_apps."),
                );
            }
        }
        return (true, String::new());
    }

    if tool_name == "take_screenshot" {
        if !app_active && restrict_gui {
            return (
                false,
                format!("take_screenshot is blocked in '{mode}' mode (restrict_global_gui=true)."),
            );
        }
        if app_active {
            let wt = args
                .get("window_title")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !wt.is_empty() {
                if !app_is_allowed(wt, &allowed_apps) {
                    return (
                        false,
                        format!("Screenshot window '{wt}' is not in allowed_apps."),
                    );
                }
            } else if restrict_gui {
                let active = platform::active_window_title();
                if !app_is_allowed(&active, &allowed_apps) {
                    return (
                        false,
                        format!("Active window '{active}' is not in allowed_apps."),
                    );
                }
            }
        }
        return (true, String::new());
    }

    if matches!(
        tool_name,
        "mouse_move" | "mouse_click" | "mouse_drag" | "mouse_scroll" | "type_text" | "press_key"
    ) {
        if !app_active && restrict_gui {
            return (
                false,
                format!("Input tool '{tool_name}' is blocked in '{mode}' mode."),
            );
        }
        if app_active {
            let active = platform::active_window_title();
            if !app_is_allowed(&active, &allowed_apps) {
                return (
                    false,
                    format!("Active window '{active}' is not in allowed_apps."),
                );
            }
        }
        return (true, String::new());
    }

    if tool_name.starts_with("browser_") {
        if app_active {
            let ok = ["chrome", "edge", "browser", "playwright"]
                .iter()
                .any(|cand| app_is_allowed(cand, &allowed_apps));
            if !ok {
                return (
                    false,
                    "Browser tools require chrome/edge/browser/playwright in allowed_apps."
                        .to_string(),
                );
            }
        }
        return (true, String::new());
    }

    if matches!(tool_name, "kill_process" | "lock_screen" | "set_volume") && restrict_gui {
        return (
            false,
            format!("System action '{tool_name}' is blocked when restrict_global_gui=true in '{mode}' mode."),
        );
    }

    (true, String::new())
}

pub fn check_command(base: &Path, command: &str, cfg_val: &Value) -> (bool, String) {
    if let Some(arr) = cfg_val
        .pointer("/security/command_denylist_regex")
        .and_then(|v| v.as_array())
    {
        for item in arr.iter().filter_map(|v| v.as_str()) {
            let pat = item.trim();
            if pat.is_empty() {
                continue;
            }
            if let Ok(re) = Regex::new(pat)
                && re.is_match(command)
            {
                let snippet: String = command.chars().take(160).collect();
                audit_log(
                    base,
                    "command_blocked",
                    &format!("pattern={pat:?} cmd={snippet:?}"),
                );
                return (
                    false,
                    format!("Blocked by command_denylist_regex rule: {pat}"),
                );
            }
        }
    }
    (true, String::new())
}

pub fn check_rate_limit(base: &Path, tool_name: &str, cfg_val: &Value) -> (bool, String) {
    let rl = cfg_val.pointer("/security/rate_limit");
    let per_min = rl
        .and_then(|r| r.get("per_minute"))
        .and_then(|v| v.as_i64())
        .unwrap_or(60)
        .max(0) as usize;
    let per_hr = rl
        .and_then(|r| r.get("per_hour"))
        .and_then(|v| v.as_i64())
        .unwrap_or(300)
        .max(0) as usize;
    let per_day = rl
        .and_then(|r| r.get("per_day"))
        .and_then(|v| v.as_i64())
        .unwrap_or(2000)
        .max(0) as usize;

    let now = now_secs();
    let mut dq = RATE_TIMESTAMPS.lock();
    while let Some(&front) = dq.front() {
        if now - front > 86_400.0 {
            dq.pop_front();
        } else {
            break;
        }
    }
    if per_day > 0 && dq.len() >= per_day {
        audit_log(base, "rate_limited", &format!("tool={tool_name} window=day"));
        return (false, format!("Rate limit exceeded ({per_day}/day)."));
    }
    if per_hr > 0 {
        let count_hr = dq.iter().filter(|&&ts| now - ts <= 3600.0).count();
        if count_hr >= per_hr {
            audit_log(base, "rate_limited", &format!("tool={tool_name} window=hour"));
            return (false, format!("Rate limit exceeded ({per_hr}/hour)."));
        }
    }
    if per_min > 0 {
        let count_min = dq.iter().filter(|&&ts| now - ts <= 60.0).count();
        if count_min >= per_min {
            audit_log(
                base,
                "rate_limited",
                &format!("tool={tool_name} window=minute"),
            );
            return (false, format!("Rate limit exceeded ({per_min}/minute)."));
        }
    }
    dq.push_back(now);
    (true, String::new())
}

pub fn reset_rate_limiter() {
    RATE_TIMESTAMPS.lock().clear();
}

pub fn build_impact_preview(tool_name: &str, args: &Map<String, Value>) -> String {
    let gs = |k: &str| {
        args.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    match tool_name {
        "delete_path" => format!("Delete path: {} (recursive={})", gs("path"), args.get("recursive").and_then(|v| v.as_bool()).unwrap_or(false)),
        "write_file" | "write_template_file" => format!("Write file: {} ({} chars)", gs("path"), gs("content").len().max(gs("template").len())),
        "move_path" => format!("Move: {} -> {}", gs("source"), gs("destination")),
        "run_command" => format!("Run shell command: {}", gs("command").chars().take(160).collect::<String>()),
        "kill_process" => format!("Terminate process PID={}", args.get("pid").cloned().unwrap_or(Value::Null)),
        _ => format!("Invoke tool '{tool_name}'"),
    }
}

fn sanitize_args_for_queue(base: &Path, args: &Map<String, Value>) -> Value {
    let mut m = Map::new();
    for (k, v) in args {
        let raw = match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let clipped = if raw.chars().count() > 600 {
            let p: String = raw.chars().take(600).collect();
            format!("{p}... [{} chars]", raw.chars().count())
        } else {
            raw
        };
        m.insert(k.clone(), json!(sanitize_output(base, &clipped)));
    }
    Value::Object(m)
}

fn prune_and_expire_approvals(items: &mut Vec<Value>, now: f64) -> bool {
    let mut changed = false;
    for item in items.iter_mut() {
        let status = item.get("status").and_then(|v| v.as_str()).unwrap_or("");
        let exp = item.get("expires_ts").and_then(|v| v.as_f64()).unwrap_or(0.0);
        if status == "pending" && exp > 0.0 && exp <= now {
            item["status"] = json!("expired");
            item["decided_at"] = json!(iso_now());
            changed = true;
        }
    }
    let pending: Vec<Value> = items
        .iter()
        .filter(|i| i.get("status").and_then(|v| v.as_str()) == Some("pending"))
        .cloned()
        .collect();
    let mut done: Vec<Value> = items
        .iter()
        .filter(|i| i.get("status").and_then(|v| v.as_str()) != Some("pending"))
        .cloned()
        .collect();
    if done.len() > 50 {
        let drain = done.len() - 50;
        done.drain(0..drain);
        changed = true;
    }
    if changed {
        let mut combined = done;
        combined.extend(pending);
        *items = combined;
    }
    changed
}

pub fn list_approvals(base: &Path) -> Vec<Value> {
    let path = approvals_file(base);
    let mut items = read_json_retry(&path, json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    if prune_and_expire_approvals(&mut items, now_secs()) {
        let _ = write_json_atomic(&path, &Value::Array(items.clone()));
    }
    items.reverse();
    items
}

pub fn decide_approval(base: &Path, approval_id: &str, decision: &str) -> Result<Value> {
    let dec = decision.trim().to_ascii_lowercase();
    if dec != "approve" && dec != "deny" {
        bail!("decision must be 'approve' or 'deny'");
    }
    let path = approvals_file(base);
    let mut items = read_json_retry(&path, json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    prune_and_expire_approvals(&mut items, now_secs());
    let Some(item) = items
        .iter_mut()
        .find(|i| i.get("id").and_then(|v| v.as_str()) == Some(approval_id))
    else {
        bail!("approval request not found: {approval_id}");
    };
    let status = item.get("status").and_then(|v| v.as_str()).unwrap_or("");
    if status != "pending" {
        bail!("approval request is no longer pending (status={status})");
    }
    let new_status = if dec == "approve" { "approved" } else { "denied" };
    item["status"] = json!(new_status);
    item["decided_at"] = json!(iso_now());
    let ret = item.clone();
    write_json_atomic(&path, &Value::Array(items))?;
    audit_log(
        base,
        "approval_decision",
        &format!("id={approval_id} decision={new_status}"),
    );
    Ok(ret)
}

fn canonical_args_hash(args: &Map<String, Value>) -> String {
    let mut keys: Vec<&String> = args.keys().collect();
    keys.sort();
    let compact: Vec<String> = keys
        .into_iter()
        .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap_or_default(), args[k]))
        .collect();
    let mut hasher = Sha256::new();
    hasher.update(format!("{{{}}}", compact.join(",")).as_bytes());
    hex::encode(hasher.finalize())[..16].to_string()
}

pub fn request_approval(
    base: &Path,
    tool_name: &str,
    args: &Map<String, Value>,
    cfg_val: &Value,
) -> (bool, String) {
    let timeout_sec = cfg_val
        .pointer("/security/approval_timeout_seconds")
        .and_then(|v| v.as_i64())
        .unwrap_or(8)
        .clamp(3, 8) as u64;
    let now = now_secs();
    let rand_b: [u8; 4] = rand::random();
    let approval_id = format!("apr_{}_{}", now as u64, hex::encode(rand_b));
    let args_hash = canonical_args_hash(args);
    let impact = sanitize_output(base, &build_impact_preview(tool_name, args));
    let entry = json!({
        "id": approval_id,
        "tool": tool_name,
        "args": sanitize_args_for_queue(base, args),
        "args_hash": args_hash,
        "impact": impact,
        "status": "pending",
        "created_at": iso_now(),
        "expires_ts": now + timeout_sec as f64,
        "timeout_seconds": timeout_sec,
    });

    let path = approvals_file(base);
    let mut items = read_json_retry(&path, json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    prune_and_expire_approvals(&mut items, now);
    items.push(entry);
    let _ = write_json_atomic(&path, &Value::Array(items));

    let deadline = now + timeout_sec as f64;
    while now_secs() < deadline {
        std::thread::sleep(Duration::from_millis(200));
        let mut cur = read_json_retry(&path, json!([]))
            .as_array()
            .cloned()
            .unwrap_or_default();
        let Some(pos) = cur
            .iter()
            .position(|i| i.get("id").and_then(|v| v.as_str()) == Some(&approval_id))
        else {
            return (
                false,
                "ERROR: Approval request was removed before decision.".to_string(),
            );
        };
        let status = cur[pos]
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        match status.as_str() {
            "approved" => {
                let stored_hash = cur[pos]
                    .get("args_hash")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !constant_time_eq(stored_hash, &args_hash) {
                    return (
                        false,
                        "ERROR: Approval ticket argument hash mismatch.".to_string(),
                    );
                }
                cur[pos]["status"] = json!("used");
                cur[pos]["decided_at"] = json!(iso_now());
                let _ = write_json_atomic(&path, &Value::Array(cur));
                return (true, String::new());
            }
            "denied" => {
                return (
                    false,
                    format!("ERROR: Action '{tool_name}' was DENIED by user via dashboard."),
                );
            }
            "expired" => {
                return (
                    false,
                    format!("ERROR: Approval for '{tool_name}' timed out after {timeout_sec}s (auto-denied)."),
                );
            }
            _ => {}
        }
    }

    let mut cur = read_json_retry(&path, json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    if let Some(item) = cur
        .iter_mut()
        .find(|i| i.get("id").and_then(|v| v.as_str()) == Some(&approval_id))
    {
        item["status"] = json!("pending_ticket");
        item["decided_at"] = json!(iso_now());
        let _ = write_json_atomic(&path, &Value::Array(cur));
    }
    audit_log(
        base,
        "approval_timeout_ticket",
        &format!("id={approval_id} tool={tool_name} timeout={timeout_sec}s"),
    );
    (false, format!("PENDING_APPROVAL:{approval_id}:{timeout_sec}s"))
}

fn dir_size_bytes(p: &Path) -> u64 {
    if p.is_file() {
        return fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    }
    walkdir::WalkDir::new(p)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| e.metadata().ok().map(|m| m.len()))
        .sum()
}

fn copy_dir_all(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let dst_p = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &dst_p)?;
        } else if ty.is_file() {
            fs::copy(entry.path(), dst_p)?;
        }
    }
    Ok(())
}

pub fn snapshot_for_undo(
    base: &Path,
    action: &str,
    path_str: &str,
    destination_str: &str,
    cfg_val: &Value,
) -> Option<String> {
    if !config::get_bool(cfg_val, "security.undo_enabled", true) {
        return None;
    }
    let max_snaps = config::get_i64(cfg_val, "security.undo_max_snapshots", 20).max(1) as usize;
    let nonce: [u8; 3] = rand::random();
    let stamp = Zoned::now().strftime("%Y%m%d_%H%M%S").to_string();
    let snap_id = format!("undo_{stamp}_{}", hex::encode(nonce));
    let snap_dir = undo_dir(base).join(&snap_id);
    let payload_path = snap_dir.join("payload");

    let src = Path::new(path_str);
    let existed = src.exists();
    let is_dir = src.is_dir();
    let mut stored_payload = false;
    let mut size_bytes = 0u64;

    if existed {
        if action == "move_path" {
            let dst = Path::new(destination_str);
            if dst.exists() {
                let sz = dir_size_bytes(dst);
                if sz <= MAX_UNDO_SNAPSHOT_BYTES && fs::create_dir_all(&snap_dir).is_ok() {
                    let ok = if dst.is_dir() {
                        copy_dir_all(dst, &payload_path).is_ok()
                    } else {
                        fs::copy(dst, &payload_path).is_ok()
                    };
                    if ok {
                        stored_payload = true;
                        size_bytes = sz;
                    }
                }
            }
        } else {
            let sz = dir_size_bytes(src);
            if sz > MAX_UNDO_SNAPSHOT_BYTES {
                audit_log(
                    base,
                    "undo_skipped",
                    &format!("action={action} path={path_str} size={sz} exceeds 50MiB"),
                );
                return None;
            }
            if fs::create_dir_all(&snap_dir).is_ok() {
                let ok = if is_dir {
                    copy_dir_all(src, &payload_path).is_ok()
                } else {
                    fs::copy(src, &payload_path).is_ok()
                };
                if ok {
                    stored_payload = true;
                    size_bytes = sz;
                }
            }
        }
    }

    let meta = json!({
        "id": snap_id,
        "timestamp": iso_now(),
        "action": action,
        "original_path": path_str,
        "destination_path": destination_str,
        "existed": existed,
        "is_dir": is_dir,
        "stored_payload": stored_payload,
        "size_bytes": size_bytes,
        "restored": false,
    });

    let idx_path = undo_index_file(base);
    let mut idx = read_json_retry(&idx_path, json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    idx.push(meta);
    while idx.len() > max_snaps {
        let old = idx.remove(0);
        if let Some(old_id) = old.get("id").and_then(|v| v.as_str()) {
            let _ = fs::remove_dir_all(undo_dir(base).join(old_id));
        }
    }
    let _ = write_json_atomic(&idx_path, &Value::Array(idx));
    Some(snap_id)
}

pub fn list_undo(base: &Path) -> Vec<Value> {
    let mut items = read_json_retry(&undo_index_file(base), json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    items.reverse();
    items
}

pub fn restore_undo(base: &Path, snapshot_id: &str) -> Result<String> {
    let idx_path = undo_index_file(base);
    let mut items = read_json_retry(&idx_path, json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    let Some(pos) = items
        .iter()
        .position(|i| i.get("id").and_then(|v| v.as_str()) == Some(snapshot_id))
    else {
        bail!("snapshot not found: {snapshot_id}");
    };
    let item = items[pos].clone();
    let action = item.get("action").and_then(|v| v.as_str()).unwrap_or("");
    let orig_str = item
        .get("original_path")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let dst_str = item
        .get("destination_path")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let existed = item.get("existed").and_then(|v| v.as_bool()).unwrap_or(false);
    let is_dir = item.get("is_dir").and_then(|v| v.as_bool()).unwrap_or(false);
    let stored = item
        .get("stored_payload")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let payload = undo_dir(base).join(snapshot_id).join("payload");
    let orig = Path::new(orig_str);

    if action == "move_path" && !dst_str.is_empty() {
        let dst = Path::new(dst_str);
        if dst.exists() {
            if let Some(par) = orig.parent() {
                fs::create_dir_all(par)?;
            }
            if fs::rename(dst, orig).is_err() {
                if dst.is_dir() {
                    copy_dir_all(dst, orig)?;
                    fs::remove_dir_all(dst)?;
                } else {
                    fs::copy(dst, orig)?;
                    fs::remove_file(dst)?;
                }
            }
        }
        if stored && payload.exists() {
            if payload.is_dir() {
                copy_dir_all(&payload, dst)?;
            } else {
                let bytes = fs::read(&payload)?;
                file_io::atomic_write_bytes(
                    dst,
                    &bytes,
                    true,
                    Some(MAX_UNDO_SNAPSHOT_BYTES as usize),
                    true,
                )?;
            }
        }
    } else if action == "write_file" && !existed {
        if orig.is_file() {
            fs::remove_file(orig)?;
        }
    } else {
        if !stored || !payload.exists() {
            bail!("Snapshot payload missing for {snapshot_id}");
        }
        if is_dir {
            if orig.exists() {
                fs::remove_dir_all(orig)?;
            }
            copy_dir_all(&payload, orig)?;
        } else {
            let bytes = fs::read(&payload)?;
            file_io::atomic_write_bytes(
                orig,
                &bytes,
                true,
                Some(MAX_UNDO_SNAPSHOT_BYTES as usize),
                true,
            )?;
        }
    }

    items[pos]["restored"] = json!(true);
    items[pos]["restored_at"] = json!(iso_now());
    let msg = format!("Restored snapshot {snapshot_id} -> {orig_str}");
    write_json_atomic(&idx_path, &Value::Array(items))?;
    audit_log(base, "undo_restore", &format!("id={snapshot_id} path={orig_str}"));
    Ok(msg)
}

pub fn undo_diff(base: &Path, snapshot_id: &str) -> Result<Value> {
    let items = read_json_retry(&undo_index_file(base), json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    let Some(item) = items
        .iter()
        .find(|i| i.get("id").and_then(|v| v.as_str()) == Some(snapshot_id))
    else {
        bail!("snapshot not found");
    };
    if item.get("is_dir").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Ok(json!({
            "id": snapshot_id,
            "diff": "(directory snapshot — text diff not applicable)"
        }));
    }
    let orig_str = item
        .get("original_path")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let payload = undo_dir(base).join(snapshot_id).join("payload");
    let before = if payload.is_file() {
        String::from_utf8_lossy(&fs::read(&payload).unwrap_or_default()).into_owned()
    } else {
        String::new()
    };
    let after = if Path::new(orig_str).is_file() {
        String::from_utf8_lossy(&fs::read(orig_str).unwrap_or_default()).into_owned()
    } else {
        String::new()
    };
    let diff = simple_unified_diff(&before, &after, &format!("snapshot/{snapshot_id}"), orig_str);
    Ok(json!({
        "id": snapshot_id,
        "path": orig_str,
        "diff": if diff.is_empty() { "(no text differences)".to_string() } else { diff },
    }))
}

pub fn simple_unified_diff(before: &str, after: &str, from_label: &str, to_label: &str) -> String {
    if before == after {
        return String::new();
    }
    let a: Vec<&str> = before.lines().collect();
    let b: Vec<&str> = after.lines().collect();
    let mut out = format!("--- {from_label}\n+++ {to_label}\n@@ -1,{} +1,{} @@\n", a.len(), b.len());
    // LCS-based compact diff capped cleanly for large files
    if a.len().saturating_mul(b.len()) <= 40_000 {
        let m = a.len();
        let n = b.len();
        let mut dp = vec![vec![0usize; n + 1]; m + 1];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i][j] = if a[i] == b[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < m && j < n {
            if a[i] == b[j] {
                out.push(' ');
                out.push_str(a[i]);
                out.push('\n');
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                out.push('-');
                out.push_str(a[i]);
                out.push('\n');
                i += 1;
            } else {
                out.push('+');
                out.push_str(b[j]);
                out.push('\n');
                j += 1;
            }
        }
        while i < m {
            out.push('-');
            out.push_str(a[i]);
            out.push('\n');
            i += 1;
        }
        while j < n {
            out.push('+');
            out.push_str(b[j]);
            out.push('\n');
            j += 1;
        }
    } else {
        for line in a.iter().take(200) {
            out.push('-');
            out.push_str(line);
            out.push('\n');
        }
        for line in b.iter().take(200) {
            out.push('+');
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

// =========================================================================
// RFC 6238 TOTP (HMAC-SHA1 + Base32)
// =========================================================================

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits = 0u8;
    for &b in data {
        buf = (buf << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHABET[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

pub fn base32_decode(input: &str) -> Result<Vec<u8>> {
    let clean = input.trim().trim_end_matches('=').to_ascii_uppercase();
    let mut buf: u32 = 0;
    let mut bits = 0u8;
    let mut out = Vec::new();
    for ch in clean.bytes() {
        if ch.is_ascii_whitespace() {
            continue;
        }
        let val = match ch {
            b'A'..=b'Z' => (ch - b'A') as u32,
            b'2'..=b'7' => (ch - b'2' + 26) as u32,
            _ => bail!("Invalid base32 character: {:?}", ch as char),
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let mut s = Sha1::new();
        s.update(key);
        k_block[..20].copy_from_slice(&s.digest().bytes());
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha1::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_digest = inner.digest().bytes();

    let mut outer = Sha1::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.digest().bytes()
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC key");
    mac.update(msg);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

pub fn totp_generate_secret() -> String {
    let bytes: [u8; 20] = rand::random();
    base32_encode(&bytes)
}

pub fn totp_code(secret_b32: &str, for_time: Option<i64>, step: i64, digits: u32) -> Result<String> {
    let key = base32_decode(secret_b32)?;
    let ts = for_time.unwrap_or_else(|| now_secs() as i64);
    let counter = (ts.div_euclid(step.max(1))) as u64;
    let hash = hmac_sha1(&key, &counter.to_be_bytes());
    let offset = (hash[19] & 0x0f) as usize;
    let bin_code = (((hash[offset] & 0x7f) as u32) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);
    let modulo = 10u32.pow(digits);
    Ok(format!("{:0width$}", bin_code % modulo, width = digits as usize))
}

pub fn totp_verify(secret_b32: &str, code: &str, window: i64) -> bool {
    let cleaned: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() != 6 || !cleaned.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let now = now_secs() as i64;
    for delta in -window..=window {
        if let Ok(expected) = totp_code(secret_b32, Some(now + delta * 30), 30, 6)
            && constant_time_eq(&expected, &cleaned)
        {
            return true;
        }
    }
    false
}

pub fn totp_uri(secret_b32: &str, account: &str, issuer: &str) -> String {
    format!(
        "otpauth://totp/{issuer}:{account}?secret={secret_b32}&issuer={issuer}&digits=6&period=30"
    )
}

pub fn load_totp_secret(base: &Path) -> String {
    fs::read_to_string(totp_file(base))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn save_totp_secret(base: &Path, secret: &str) -> Result<()> {
    let p = totp_file(base);
    file_io::atomic_write_text(&p, &format!("{}\n", secret.trim()), "utf-8", false, true, Some("\n"), None)?;
    let _ = platform::restrict_file_permissions(&p);
    Ok(())
}

pub fn clear_totp_secret(base: &Path) -> Result<()> {
    let p = totp_file(base);
    if p.is_file() {
        fs::remove_file(p)?;
    }
    Ok(())
}

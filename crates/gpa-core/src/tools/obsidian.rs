use crate::config;
use crate::file_io;
use crate::security;
use anyhow::{Result, bail};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const PROTECTED_SEGMENTS: &[&str] = &[
    ".git",
    ".ssh",
    ".obsidian",
    ".gnupg",
    ".env",
    "secret-token.txt",
    "admin-token.txt",
    "admin-totp.txt",
];

fn vault_root(base: &Path, cfg_val: &Value) -> Result<PathBuf> {
    let raw = config::get_str(cfg_val, "features.obsidian_vault_dir", "");
    if raw.trim().is_empty() {
        bail!("Obsidian vault is not configured (set features.obsidian_vault_dir in Settings).");
    }
    let expanded = security::expand_path(raw.trim());
    let root = security::canonicalize_clean(&expanded)?;
    if !root.is_dir() {
        bail!("Configured obsidian_vault_dir is not a directory: {}", root.display());
    }
    let base_abs = security::canonicalize_clean(base).unwrap_or_else(|_| base.to_path_buf());
    if security::is_within(&root, &base_abs) || security::is_within(&base_abs, &root) {
        bail!("obsidian_vault_dir must not overlap agent base directory.");
    }
    Ok(root)
}

fn validate_rel_segment(rel: &str) -> Result<PathBuf> {
    if rel.contains('\0') {
        bail!("NUL byte in path is forbidden");
    }
    let norm = rel.trim().replace('\\', "/");
    if norm.starts_with('/') || (norm.len() >= 2 && norm.as_bytes()[1] == b':') {
        bail!("Absolute paths are forbidden inside Obsidian vault: {rel}");
    }
    let mut pb = PathBuf::new();
    for seg in norm.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            bail!("Relative traversal segment forbidden inside Obsidian vault: {rel}");
        }
        let low = seg.to_ascii_lowercase();
        if PROTECTED_SEGMENTS.contains(&low.as_str()) || low.starts_with(".obsidian") {
            bail!("Protected segment forbidden inside Obsidian vault: {seg}");
        }
        pb.push(seg);
    }
    Ok(pb)
}

fn is_protected_entry(p: &Path) -> bool {
    p.components().any(|c| {
        let low = c.as_os_str().to_string_lossy().to_ascii_lowercase();
        PROTECTED_SEGMENTS.contains(&low.as_str()) || low.starts_with(".obsidian")
    })
}

pub fn obsidian_list(base: &Path, subdir: &str, limit: usize, cfg_val: &Value) -> Result<String> {
    let root = vault_root(base, cfg_val)?;
    let rel = validate_rel_segment(subdir)?;
    let scope = root.join(&rel);
    if !security::is_within(&scope, &root) {
        bail!("Subdirectory escapes vault root");
    }
    if !scope.is_dir() {
        bail!("Vault directory does not exist: {subdir}");
    }
    let cap = limit.clamp(1, 500);
    let mut notes = Vec::new();
    for entry in WalkDir::new(&scope).follow_links(false).into_iter().filter_map(|e| e.ok()) {
        if entry.file_type().is_symlink() || !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        if let Ok(r) = p.strip_prefix(&root) {
            if is_protected_entry(r) {
                continue;
            }
            if p.extension().map(|e| e.eq_ignore_ascii_case("md")).unwrap_or(false) {
                let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                notes.push((r.to_string_lossy().replace('\\', "/"), sz));
            }
        }
    }
    notes.sort_by(|a, b| a.0.cmp(&b.0));
    if notes.is_empty() {
        return Ok("No Markdown notes found in scope.".to_string());
    }
    let total = notes.len();
    let shown: Vec<String> = notes
        .into_iter()
        .take(cap)
        .map(|(r, sz)| format!("- {r} ({sz} B)"))
        .collect();
    Ok(format!(
        "Obsidian notes ({} shown, {total} total in scope):\n{}",
        shown.len(),
        shown.join("\n")
    ))
}

pub fn obsidian_search(
    base: &Path,
    query: &str,
    subdir: &str,
    max_results: usize,
    cfg_val: &Value,
) -> Result<String> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        bail!("Search query is required");
    }
    let root = vault_root(base, cfg_val)?;
    let rel = validate_rel_segment(subdir)?;
    let scope = root.join(&rel);
    if !security::is_within(&scope, &root) || !scope.is_dir() {
        bail!("Invalid vault search scope");
    }
    let cap = max_results.clamp(1, 100);
    let mut hits = Vec::new();
    for entry in WalkDir::new(&scope).follow_links(false).into_iter().filter_map(|e| e.ok()) {
        if hits.len() >= cap {
            break;
        }
        if entry.file_type().is_symlink() || !entry.file_type().is_file() {
            continue;
        }
        let p = entry.path();
        if !p.extension().map(|e| e.eq_ignore_ascii_case("md")).unwrap_or(false) {
            continue;
        }
        let Ok(r) = p.strip_prefix(&root) else { continue };
        if is_protected_entry(r) {
            continue;
        }
        let rel_str = r.to_string_lossy().replace('\\', "/");
        if rel_str.to_ascii_lowercase().contains(&q) {
            hits.push(format!("- {rel_str} [filename match]"));
            continue;
        }
        if let Ok(content) = fs::read_to_string(p)
            && let Some((idx, line)) = content
                .lines()
                .enumerate()
                .find(|(_, l)| l.to_ascii_lowercase().contains(&q))
        {
            let snippet: String = line.trim().chars().take(160).collect();
            hits.push(format!("- {rel_str}:{}: {snippet}", idx + 1));
        }
    }
    if hits.is_empty() {
        return Ok(format!("No Obsidian matches for '{query}'."));
    }
    Ok(format!(
        "Obsidian search results for '{query}' ({}):\n{}",
        hits.len(),
        hits.join("\n")
    ))
}

pub fn obsidian_read(
    base: &Path,
    note_path: &str,
    max_chars: usize,
    cfg_val: &Value,
) -> Result<String> {
    let root = vault_root(base, cfg_val)?;
    let mut rel = validate_rel_segment(note_path)?;
    if rel.as_os_str().is_empty() {
        bail!("note_path is required");
    }
    let mut target = root.join(&rel);
    if !target.is_file() && rel.extension().is_none() {
        rel.set_extension("md");
        target = root.join(&rel);
    }
    let meta = fs::symlink_metadata(&target)?;
    if meta.file_type().is_symlink() {
        bail!("Refusing to follow symlink inside Obsidian vault");
    }
    let canonical = security::canonicalize_clean(&target)?;
    if !security::is_within(&canonical, &root) {
        bail!("Note path escapes Obsidian vault");
    }
    let content = fs::read_to_string(&canonical)?;
    let cap = max_chars.clamp(500, 100_000);
    let total = content.chars().count();
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    if total > cap {
        let head: String = content.chars().take(cap).collect();
        Ok(format!(
            "# {rel_str}\n\n{head}\n\n... [truncated {} chars; total={total}]",
            total - cap
        ))
    } else {
        Ok(format!("# {rel_str}\n\n{content}"))
    }
}

pub fn obsidian_write(
    base: &Path,
    note_path: &str,
    content: &str,
    mode: &str,
    cfg_val: &Value,
) -> Result<String> {
    let root = vault_root(base, cfg_val)?;
    let mut rel = validate_rel_segment(note_path)?;
    if rel.as_os_str().is_empty() {
        bail!("note_path is required");
    }
    if rel.extension().is_none() {
        rel.set_extension("md");
    }
    if !rel
        .extension()
        .map(|e| e.eq_ignore_ascii_case("md"))
        .unwrap_or(false)
    {
        bail!("obsidian_write only allows .md notes");
    }
    let target = root.join(&rel);
    if let Some(par) = target.parent() {
        fs::create_dir_all(par)?;
        let par_canon = security::canonicalize_clean(par)?;
        if !security::is_within(&par_canon, &root) {
            bail!("Target parent escapes Obsidian vault");
        }
    }
    if target.exists() && fs::symlink_metadata(&target)?.file_type().is_symlink() {
        bail!("Refusing to overwrite symlink inside Obsidian vault");
    }
    let m = mode.trim().to_ascii_lowercase();
    let append = match m.as_str() {
        "create" => {
            if target.exists() {
                bail!("Note already exists (mode=create): {}", rel.display());
            }
            false
        }
        "append" => true,
        "overwrite" | "" => false,
        other => bail!("Invalid mode '{other}': expected overwrite, append, or create"),
    };
    security::snapshot_for_undo(base, "write_file", &target.to_string_lossy(), "", cfg_val);
    file_io::atomic_write_text(&target, content, "utf-8", append, true, Some("\n"), None)?;
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    security::audit_log(
        base,
        "obsidian_write",
        &format!("note={rel_str} mode={m} chars={}", content.chars().count()),
    );
    Ok(format!(
        "OK: wrote Obsidian note '{rel_str}' (mode={}, {} chars)",
        if m.is_empty() { "overwrite" } else { &m },
        content.chars().count()
    ))
}

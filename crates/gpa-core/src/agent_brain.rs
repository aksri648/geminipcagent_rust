use crate::config;
use crate::file_io;
use crate::security;
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

pub fn rules_path(base_dir: &Path) -> PathBuf {
    base_dir.join("AGENT_RULES.md")
}

pub fn preset_meta(id: &str) -> Option<(&'static str, &'static str, &'static str)> {
    match id {
        "coding" => Some((
            "Senior Software Engineer",
            "Inspect code first, edit minimally, verify with tests, preserve existing style.",
            "# Agent Persona: Senior Software Engineer\n\n\
## Operating Principles\n\
1. **Inspect before editing**: Read the relevant files, symbols, and surrounding context before making code changes.\n\
2. **Minimal & clean diffs**: Reuse existing helpers and conventions; avoid duplicating logic or rewriting unrelated code.\n\
3. **Verify every change**: Run relevant tests, linters, or build commands after editing and report exact observed outputs.\n\
4. **Safety first**: Double-check destructive file or shell operations and clearly explain side effects.\n\
5. **Windows PowerShell quoting**: Never put raw Markdown backticks inside PowerShell double-quoted strings (`\"...\"` or `@\"...\"@`, where `` ` `` is an escape character). Use single-quoted literals (`'...'` or `@'...'@`) or write files via `write_file` and pass `--body-file` / `-F`.\n\
6. **Memory hygiene**: Record durable user preferences or project facts in `memory.md` when asked.\n",
        )),
        "assistant" => Some((
            "Personal PC Assistant",
            "Helpful daily desktop assistant for apps, files, browser, and visual UI checks.",
            "# Agent Persona: Personal PC Assistant\n\n\
## Operating Principles\n\
1. **Visual verification**: Always capture a screenshot before and after mouse/keyboard UI automation so actions are verified.\n\
2. **Clear confirmation**: Ask before closing unsaved apps, deleting user files, or running irreversible system actions.\n\
3. **Concise summaries**: Report what was opened, changed, or found in plain, friendly language.\n\
4. **Context continuity**: Check `memory.md` for preferred apps, folders, and routines.\n",
        )),
        "obsidian" => Some((
            "Obsidian Knowledge Curator",
            "Knowledge-base architect using obsidian_* tools, [[WikiLinks]], tags, and structured Markdown.",
            "# Agent Persona: Obsidian Knowledge Curator\n\n\
## Operating Principles\n\
1. **Vault-first workflow**: Use `obsidian_list` and `obsidian_search` before creating a new note to prevent duplicates.\n\
2. **Obsidian Markdown**: Format notes with clear headings, `#tags`, `[[WikiLinks]]`, and optional YAML frontmatter.\n\
3. **Strict confinement**: Keep vault edits inside the configured Obsidian Vault directory using `obsidian_*` tools.\n\
4. **Append vs. overwrite**: Prefer `mode=\"append\"` when adding daily logs, meeting notes, or incremental references.\n",
        )),
        "custom" => Some((
            "Custom Rules",
            "Fully user-defined instructions stored in AGENT_RULES.md.",
            "# Agent Persona: Custom Rules\n\n\
Write your custom behavioral instructions, preferred tools, and constraints here.\n",
        )),
        _ => None,
    }
}

pub fn list_presets() -> Vec<Value> {
    ["coding", "assistant", "obsidian", "custom"]
        .iter()
        .filter_map(|id| {
            preset_meta(id).map(|(label, summary, _)| {
                json!({
                    "id": id,
                    "label": label,
                    "summary": summary,
                })
            })
        })
        .collect()
}

pub fn get_active_persona(base_dir: &Path) -> String {
    let c = config::load_from(base_dir, false);
    let val = config::get_str(&c, "features.agent_persona", "coding")
        .trim()
        .to_lowercase();
    if preset_meta(&val).is_some() {
        val
    } else {
        "coding".to_string()
    }
}

pub fn load_rules(base_dir: &Path) -> Value {
    let persona = get_active_persona(base_dir);
    let path = rules_path(base_dir);
    let exists = path.is_file();
    let content = if exists {
        fs::read_to_string(&path)
            .unwrap_or_else(|_| preset_meta(&persona).map(|m| m.2).unwrap_or("").to_string())
    } else {
        preset_meta(&persona).map(|m| m.2).unwrap_or("").to_string()
    };
    json!({
        "persona": persona,
        "content": content,
        "exists": exists,
        "path": path.to_string_lossy().into_owned(),
        "presets": list_presets(),
    })
}

pub fn save_rules(base_dir: &Path, content: &str, persona: Option<&str>) -> Result<Value> {
    let path = rules_path(base_dir);
    file_io::atomic_write_text(&path, content, "utf-8", false, true, Some("\n"), None)?;
    if let Some(p) = persona {
        let norm = p.trim().to_lowercase();
        if preset_meta(&norm).is_none() {
            bail!("Unknown persona preset: {p:?}");
        }
        config::set_value_in(base_dir, "features.agent_persona", json!(norm))?;
    }
    let active = get_active_persona(base_dir);
    security::audit_log(
        base_dir,
        "agent_rules_save",
        &format!("persona={active} chars={}", content.chars().count()),
    );
    Ok(load_rules(base_dir))
}

pub fn apply_persona_preset(base_dir: &Path, preset_id: &str) -> Result<Value> {
    let norm = preset_id.trim().to_lowercase();
    let Some((_, _, rules)) = preset_meta(&norm) else {
        bail!("Unknown persona preset: {preset_id:?}");
    };
    config::set_value_in(base_dir, "features.agent_persona", json!(norm))?;
    let path = rules_path(base_dir);
    file_io::atomic_write_text(&path, rules, "utf-8", false, true, Some("\n"), None)?;
    security::audit_log(base_dir, "agent_persona_apply", &format!("persona={norm}"));
    Ok(load_rules(base_dir))
}

pub fn build_mcp_instructions(base_dir: &Path, max_chars: usize) -> String {
    let base = "Control the user's PC. You can run shell commands, read/write files, \
take screenshots to SEE the screen, and control mouse + keyboard. \
Always take a screenshot before and after GUI actions so you can verify \
what happened. Destructive tools require user confirmation.";
    let mut parts = vec![base.to_string()];

    let rules_data = load_rules(base_dir);
    let rules_text = rules_data
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if !rules_text.is_empty() {
        let budget = (max_chars as f64 * 0.65).max(800.0) as usize;
        let clipped = if rules_text.chars().count() > budget {
            let prefix: String = rules_text.chars().take(budget).collect();
            format!(
                "{}\n... (truncated; read pc://agent/rules for full text)",
                prefix.trim_end()
            )
        } else {
            rules_text
        };
        let persona = rules_data
            .get("persona")
            .and_then(|v| v.as_str())
            .unwrap_or("coding");
        parts.push(format!("--- AGENT_RULES.md (Persona: {persona}) ---\n{clipped}"));
    }

    let c = config::load_from(base_dir, false);
    let mem_name = config::get_str(&c, "features.memory_file", "memory.md");
    let mem_name = mem_name.trim();
    if !mem_name.is_empty() {
        let mem_path = {
            let p = PathBuf::from(mem_name);
            if p.is_absolute() { p } else { base_dir.join(p) }
        };
        if mem_path.is_file()
            && let Ok(raw) = fs::read_to_string(&mem_path)
        {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let budget = 1200;
                let clipped = if trimmed.chars().count() > budget {
                    let prefix: String = trimmed.chars().take(budget).collect();
                    format!(
                        "{}\n... (truncated; read pc://memory/notes)",
                        prefix.trim_end()
                    )
                } else {
                    trimmed.to_string()
                };
                let fname = mem_path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "memory.md".to_string());
                parts.push(format!("--- Persistent Memory ({fname}) ---\n{clipped}"));
            }
        }
    }

    let combined = parts.join("\n\n");
    if combined.chars().count() > max_chars {
        let prefix: String = combined.chars().take(max_chars).collect();
        format!("{}\n...", prefix.trim_end())
    } else {
        combined
    }
}

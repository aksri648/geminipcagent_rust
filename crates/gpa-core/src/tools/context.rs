use crate::agent_brain;
use crate::capabilities;
use crate::config;
use crate::security;
use crate::tool_registry::ToolRegistry;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use unicode_segmentation::UnicodeSegmentation;

pub fn prompts_file(base: &Path) -> PathBuf {
    base.join("prompts.json")
}

pub fn load_prompts(base: &Path) -> Vec<Value> {
    let val = security::read_json_retry(&prompts_file(base), json!([]));
    if let Some(arr) = val.as_array() {
        arr.clone()
    } else if let Some(arr) = val.get("items").and_then(|v| v.as_array()) {
        arr.clone()
    } else {
        Vec::new()
    }
}

fn summarize_memory_graphemes(text: &str, budget: usize) -> String {
    let graphemes: Vec<&str> = text.graphemes(true).collect();
    if graphemes.len() <= budget {
        return text.to_string();
    }
    let head_len = ((budget as f64) * 0.6).round() as usize;
    let tail_len = budget.saturating_sub(head_len);
    let head: String = graphemes[..head_len].concat();
    let tail: String = graphemes[graphemes.len() - tail_len..].concat();
    format!("{head}\n\n... [truncated {} graphemes] ...\n\n{tail}", graphemes.len() - budget)
}

pub fn agent_bootstrap(
    base: &Path,
    include_full_memory: bool,
    max_prompts: usize,
    cfg_val: &Value,
) -> String {
    let rules_data = agent_brain::load_rules(base);
    let rules_text = security::sanitize_output(
        base,
        rules_data
            .get("content")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
    );
    let persona = rules_data
        .get("persona")
        .and_then(|v| v.as_str())
        .unwrap_or("coding")
        .to_string();

    let mem_name = config::get_str(cfg_val, "features.memory_file", "memory.md");
    let mem_fname = Path::new(&mem_name)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "memory.md".to_string());
    let mem_path = base.join(&mem_fname);
    let raw_mem = fs::read_to_string(&mem_path).unwrap_or_default();
    let mem_budget = if include_full_memory { 16_000 } else { 2_000 };
    let mem_summary = security::sanitize_output(base, &summarize_memory_graphemes(&raw_mem, mem_budget));

    let cap = max_prompts.clamp(1, 200);
    let prompts = load_prompts(base);
    let prompt_catalog: Vec<Value> = prompts
        .iter()
        .rev()
        .take(cap)
        .map(|p| {
            let desc_raw = p.get("text").and_then(|v| v.as_str()).unwrap_or("");
            let desc_clip: String = desc_raw.chars().take(120).collect();
            json!({
                "id": p.get("id").cloned().unwrap_or(Value::Null),
                "title": security::sanitize_output(base, p.get("title").and_then(|v| v.as_str()).unwrap_or("")),
                "tags": p.get("tags").and_then(|v| v.as_array()).map(|a| {
                    a.iter().filter_map(|v| v.as_str().map(|s| security::sanitize_output(base, s))).collect::<Vec<_>>()
                }).unwrap_or_default(),
                "description": security::sanitize_output(base, &desc_clip),
            })
        })
        .collect();

    let caps = capabilities::get_platform_capabilities();
    let mut domains: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for spec in ToolRegistry::list_all() {
        if security::effective_policy(&spec.name, cfg_val) == "deny" {
            continue;
        }
        if !capabilities::is_tool_available(&spec.name, &caps).0 {
            continue;
        }
        domains
            .entry(spec.category)
            .or_default()
            .push(spec.name);
    }
    let domains_json: Map<String, Value> = domains
        .into_iter()
        .map(|(k, v)| (k, json!(v)))
        .collect();

    let ver = config::get_app_version(base);
    let mut hasher = Sha256::new();
    hasher.update(rules_text.as_bytes());
    hasher.update(mem_summary.as_bytes());
    let ctx_hash = &hex::encode(hasher.finalize())[..12];
    let context_version = format!("ctx_{ver}_{ctx_hash}");

    let vault_dir = config::get_str(cfg_val, "features.obsidian_vault_dir", "");
    let vault_ok = !vault_dir.is_empty() && Path::new(&vault_dir).is_dir();

    let payload = json!({
        "status": "ok",
        "context_version": context_version,
        "last_updated": security::iso_now(),
        "node": {
            "name": config::get_node_name(cfg_val),
            "version": ver,
            "os_family": caps.os_family,
            "os_label": caps.os_label,
            "display_server": caps.display_server,
            "capabilities": caps,
            "access_scope": cfg_val.pointer("/security/access_scope").cloned().unwrap_or(json!({})),
            "obsidian_vault_configured": vault_ok,
        },
        "persona": persona,
        "agent_rules": rules_text,
        "memory_file": mem_fname,
        "memory_summary": mem_summary,
        "memory_truncated": raw_mem.graphemes(true).count() > mem_budget,
        "prompts_total": prompts.len(),
        "prompt_catalog": prompt_catalog,
        "available_tools_by_domain": Value::Object(domains_json),
    });
    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
}

pub fn prompt_list(base: &Path, query: &str, tag: &str, limit: usize) -> String {
    let q = query.trim().to_ascii_lowercase();
    let tag_f = tag.trim().to_ascii_lowercase();
    let cap = limit.clamp(1, 200);
    let all = load_prompts(base);
    let mut matched = Vec::new();
    for p in all.iter().rev() {
        let title = p.get("title").and_then(|v| v.as_str()).unwrap_or("");
        let text = p.get("text").and_then(|v| v.as_str()).unwrap_or("");
        let tags: Vec<String> = p
            .get("tags")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        if !tag_f.is_empty() && !tags.iter().any(|t| t.to_ascii_lowercase() == tag_f) {
            continue;
        }
        if !q.is_empty()
            && !title.to_ascii_lowercase().contains(&q)
            && !text.to_ascii_lowercase().contains(&q)
            && !tags.iter().any(|t| t.to_ascii_lowercase().contains(&q))
        {
            continue;
        }
        let desc: String = text.chars().take(120).collect();
        matched.push(json!({
            "id": p.get("id").cloned().unwrap_or(Value::Null),
            "title": security::sanitize_output(base, title),
            "tags": tags.iter().map(|t| security::sanitize_output(base, t)).collect::<Vec<_>>(),
            "description": security::sanitize_output(base, &desc),
            "last_modified": p.get("created_at").cloned().unwrap_or(Value::Null),
        }));
    }
    let matched_count = matched.len();
    matched.truncate(cap);
    let payload = json!({
        "status": "ok",
        "file": "prompts.json",
        "total_saved": all.len(),
        "matched_count": matched_count,
        "query": query,
        "tag": tag,
        "items": matched,
        "note": "Use prompt_get(prompt_id) to retrieve full prompt text.",
    });
    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
}

pub fn prompt_get(base: &Path, prompt_id: &str) -> String {
    let pid = prompt_id.trim();
    let all = load_prompts(base);
    let Some(p) = all
        .into_iter()
        .find(|item| item.get("id").and_then(|v| v.as_str()) == Some(pid))
    else {
        return format!("ERROR: Prompt not found: {pid}");
    };
    let title = security::sanitize_output(base, p.get("title").and_then(|v| v.as_str()).unwrap_or(""));
    let text = security::sanitize_output(base, p.get("text").and_then(|v| v.as_str()).unwrap_or(""));
    let tags: Vec<String> = p
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| security::sanitize_output(base, s)))
                .collect()
        })
        .unwrap_or_default();
    let payload = json!({
        "id": pid,
        "title": title,
        "tags": tags,
        "text": text,
        "last_modified": p.get("created_at").cloned().unwrap_or(Value::Null),
    });
    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
}

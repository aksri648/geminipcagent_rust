use crate::agent_brain;
use crate::config;
use crate::security;
use crate::tool_registry::ToolRegistry;
use anyhow::{Result, bail};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};

pub fn profiles_file(base_dir: &Path) -> PathBuf {
    base_dir.join("profiles.json")
}

pub fn builtin_profiles() -> Vec<Value> {
    let catalog = ToolRegistry::list_all();
    let mut read_only_policy = Map::new();
    let mut safe_coding_policy = Map::new();
    for spec in catalog {
        read_only_policy.insert(
            spec.name.clone(),
            json!(if spec.read_only_hint { "allow" } else { "deny" }),
        );
        safe_coding_policy.insert(
            spec.name.clone(),
            json!(if spec.read_only_hint { "allow" } else { "ask" }),
        );
    }

    vec![
        json!({
            "id": "safe_coding",
            "name": "Safe Coding Agent",
            "description": "Least-privilege coding mode: project scope (never falls back to full), read-only allowed, 'ask' with approval for mutating/destructive tools, Coding persona.",
            "builtin": true,
            "default_policy": "deny",
            "require_approval": true,
            "tool_policy": Value::Object(safe_coding_policy),
            "access_scope_mode": "project",
            "agent_persona": "coding",
        }),
        json!({
            "id": "read_only",
            "name": "Read-Only Explorer",
            "description": "Strict inspection mode: only read-only tools are visible; all mutating/destructive/external tools hidden; Access Scope restrictions preserved; Dashboard manual runs blocked.",
            "builtin": true,
            "default_policy": "deny",
            "require_approval": false,
            "tool_policy": Value::Object(read_only_policy),
            "access_scope_mode": "preserve",
            "agent_persona": "assistant",
        }),
        json!({
            "id": "full_control",
            "name": "Full Control",
            "description": "Unrestricted mode: full folder/app access with all built-in tools allowed (core secret & denylist guardrails remain active).",
            "builtin": true,
            "default_policy": "allow",
            "require_approval": false,
            "tool_policy": {},
            "access_scope_mode": "full",
            "agent_persona": "assistant",
        }),
    ]
}

fn load_custom_profiles(base_dir: &Path) -> Vec<Value> {
    let val = security::read_json_retry(&profiles_file(base_dir), json!([]));
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter(|item| {
            item.get("id").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false)
                && item.get("name").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false)
        })
        .map(|item| {
            let mut clean = item.clone();
            clean["builtin"] = json!(false);
            clean
        })
        .collect()
}

fn save_custom_profiles(base_dir: &Path, items: &[Value]) -> Result<()> {
    security::write_json_atomic(&profiles_file(base_dir), &Value::Array(items.to_vec()))
}

pub fn list_profiles(base_dir: &Path) -> Value {
    let c = config::load_from(base_dir, false);
    let active = config::get_str(&c, "security.active_profile", "");
    let mut profiles = builtin_profiles();
    profiles.extend(load_custom_profiles(base_dir));
    json!({
        "profiles": profiles,
        "active_profile": active,
    })
}

pub fn save_custom_profile(base_dir: &Path, name: &str, description: &str) -> Result<Value> {
    let clean_name: String = name.trim().chars().take(60).collect();
    if clean_name.is_empty() {
        bail!("Profile name is required.");
    }
    let clean_desc: String = description.trim().chars().take(240).collect();
    let c = config::load_from(base_dir, true);
    let sec = c.get("security").cloned().unwrap_or_else(|| json!({}));
    let feat = c.get("features").cloned().unwrap_or_else(|| json!({}));
    let rand_id: [u8; 3] = rand::random();
    let id = format!("prf_{}", hex::encode(rand_id));
    let entry = json!({
        "id": id,
        "name": clean_name,
        "description": if clean_desc.is_empty() { "Saved custom configuration snapshot".to_string() } else { clean_desc },
        "builtin": false,
        "default_policy": sec.get("default_policy").and_then(|v| v.as_str()).unwrap_or("allow"),
        "require_approval": sec.get("require_approval").and_then(|v| v.as_bool()).unwrap_or(false),
        "tool_policy": sec.get("tool_policy").cloned().unwrap_or_else(|| json!({})),
        "access_scope": sec.get("access_scope").cloned().unwrap_or_else(|| json!({
            "mode": "full",
            "allowed_projects": [],
            "allowed_apps": [],
            "restrict_global_gui": true
        })),
        "agent_persona": feat.get("agent_persona").and_then(|v| v.as_str()).unwrap_or("coding"),
    });
    let mut customs = load_custom_profiles(base_dir);
    customs.push(entry.clone());
    save_custom_profiles(base_dir, &customs)?;
    security::audit_log(
        base_dir,
        "profile_saved",
        &format!("id={id} name={clean_name:?}"),
    );
    Ok(entry)
}

pub fn apply_profile(base_dir: &Path, profile_id: &str) -> Result<Value> {
    let pid = profile_id.trim();
    let mut all = builtin_profiles();
    all.extend(load_custom_profiles(base_dir));
    let Some(target) = all
        .into_iter()
        .find(|p| p.get("id").and_then(|v| v.as_str()) == Some(pid))
    else {
        bail!("Profile not found: {pid}");
    };

    let mut c = config::load_from(base_dir, true);
    if !c.get("security").map(|v| v.is_object()).unwrap_or(false) {
        c["security"] = json!({});
    }
    if !c.get("features").map(|v| v.is_object()).unwrap_or(false) {
        c["features"] = json!({});
    }
    c["security"]["default_policy"] = json!(
        target
            .get("default_policy")
            .and_then(|v| v.as_str())
            .unwrap_or("allow")
    );
    c["security"]["require_approval"] = json!(
        target
            .get("require_approval")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    );
    c["security"]["tool_policy"] = target
        .get("tool_policy")
        .cloned()
        .unwrap_or_else(|| json!({}));
    c["security"]["active_profile"] = json!(pid);

    if target.get("builtin").and_then(|v| v.as_bool()).unwrap_or(false) {
        let mut cur_scope = c["security"]
            .get("access_scope")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let projects = cur_scope
            .get("allowed_projects")
            .cloned()
            .unwrap_or_else(|| json!([]));
        let apps = cur_scope
            .get("allowed_apps")
            .cloned()
            .unwrap_or_else(|| json!([]));
        let restrict = cur_scope
            .get("restrict_global_gui")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let mode_rule = target
            .get("access_scope_mode")
            .and_then(|v| v.as_str())
            .unwrap_or("full");
        if mode_rule == "preserve" {
            cur_scope["restrict_global_gui"] = json!(restrict);
            c["security"]["access_scope"] = cur_scope;
        } else if mode_rule == "project" || mode_rule == "project_if_configured" {
            c["security"]["access_scope"] = json!({
                "mode": "project",
                "allowed_projects": projects,
                "allowed_apps": apps,
                "restrict_global_gui": restrict,
            });
        } else {
            let new_mode = match mode_rule {
                "full" | "project" | "app" | "combined" => mode_rule,
                _ => "project",
            };
            c["security"]["access_scope"] = json!({
                "mode": new_mode,
                "allowed_projects": projects,
                "allowed_apps": apps,
                "restrict_global_gui": restrict,
            });
        }
    } else if let Some(saved_scope) = target.get("access_scope").filter(|v| v.is_object()) {
        c["security"]["access_scope"] = saved_scope.clone();
    }

    let persona = target
        .get("agent_persona")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if !persona.is_empty() {
        c["features"]["agent_persona"] = json!(persona);
    }

    config::save_to(base_dir, &c)?;
    if matches!(persona.as_str(), "coding" | "assistant" | "obsidian") {
        let _ = agent_brain::apply_persona_preset(base_dir, &persona);
    }
    let name = target.get("name").and_then(|v| v.as_str()).unwrap_or(pid);
    security::audit_log(
        base_dir,
        "profile_applied",
        &format!("id={pid} name={name:?}"),
    );

    let mut out = json!({
        "profile": target,
        "config": config::get_redacted(base_dir),
    });
    let final_mode = config::get_str(&c, "security.access_scope.mode", "project");
    let has_projects = c
        .pointer("/security/access_scope/allowed_projects")
        .and_then(|v| v.as_array())
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    if matches!(final_mode.as_str(), "project" | "combined") && !has_projects {
        out["onboarding_notice"] = json!(
            "No approved workspace folders configured yet. Project-scoped file, Git, and shell operations \
remain restricted until you add allowed project folders in Security -> Profiles & Scope."
        );
    }
    Ok(out)
}

pub fn delete_custom_profile(base_dir: &Path, profile_id: &str) -> (bool, String) {
    let pid = profile_id.trim();
    if builtin_profiles()
        .iter()
        .any(|b| b.get("id").and_then(|v| v.as_str()) == Some(pid))
    {
        return (false, "Cannot delete a built-in profile.".to_string());
    }
    let customs = load_custom_profiles(base_dir);
    let orig_len = customs.len();
    let kept: Vec<Value> = customs
        .into_iter()
        .filter(|p| p.get("id").and_then(|v| v.as_str()) != Some(pid))
        .collect();
    if kept.len() == orig_len {
        return (false, format!("Profile not found: {pid}"));
    }
    if let Err(e) = save_custom_profiles(base_dir, &kept) {
        return (false, format!("Failed saving profiles: {e}"));
    }
    security::audit_log(base_dir, "profile_deleted", &format!("id={pid}"));
    (true, format!("Deleted profile '{pid}'"))
}

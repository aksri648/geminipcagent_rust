use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    ReadOnly,
    Mutating,
    Destructive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    None,
    File,
    Shell,
    App,
    Gui,
    Network,
    External,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub category: String,
    pub risk_tier: RiskTier,
    pub scope_kind: ScopeKind,
    pub path_args: Vec<String>,
    pub mutates_state: bool,
    pub source: String,
    pub external_server_id: Option<String>,
    pub read_only_hint: bool,
}

impl ToolSpec {
    fn builtin(
        name: &str,
        category: &str,
        risk_tier: RiskTier,
        scope_kind: ScopeKind,
        path_args: &[&str],
        mutates_state: bool,
        read_only_hint: bool,
    ) -> Self {
        Self {
            name: name.to_string(),
            category: category.to_string(),
            risk_tier,
            scope_kind,
            path_args: path_args.iter().map(|s| (*s).to_string()).collect(),
            mutates_state,
            source: "builtin".to_string(),
            external_server_id: None,
            read_only_hint,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExternalServerEntry {
    pub enabled: bool,
    pub config: serde_json::Value,
    pub tool_names: Vec<String>,
}

struct RegistryState {
    tools: HashMap<String, ToolSpec>,
    order: Vec<String>,
    external_servers: HashMap<String, ExternalServerEntry>,
}

fn builtin_specs() -> Vec<ToolSpec> {
    use RiskTier::*;
    use ScopeKind::*;
    vec![
        // System tools (8)
        ToolSpec::builtin("get_system_info", "System", ReadOnly, None, &[], false, true),
        ToolSpec::builtin("list_processes", "System", ReadOnly, None, &[], false, true),
        ToolSpec::builtin("get_battery_info", "System", ReadOnly, None, &[], false, true),
        ToolSpec::builtin("kill_process", "System", Destructive, None, &[], true, false),
        ToolSpec::builtin("open_application", "System", Mutating, App, &["target"], false, false),
        ToolSpec::builtin("set_volume", "System", Mutating, None, &[], true, false),
        ToolSpec::builtin("lock_screen", "System", Destructive, None, &[], true, false),
        ToolSpec::builtin("prevent_sleep", "System", Mutating, None, &[], true, false),
        // File tools (9)
        ToolSpec::builtin("read_file", "File", ReadOnly, File, &["path"], false, true),
        ToolSpec::builtin("write_file", "File", Mutating, File, &["path"], true, false),
        ToolSpec::builtin("write_template_file", "File", Mutating, File, &["path"], true, false),
        ToolSpec::builtin("edit_file", "File", Mutating, File, &["path"], true, false),
        ToolSpec::builtin("list_directory", "File", ReadOnly, File, &["path"], false, true),
        ToolSpec::builtin("search_files", "File", ReadOnly, File, &["root"], false, true),
        ToolSpec::builtin("delete_path", "File", Destructive, File, &["path"], true, false),
        ToolSpec::builtin(
            "move_path",
            "File",
            Destructive,
            File,
            &["source", "destination"],
            true,
            false,
        ),
        ToolSpec::builtin("read_image", "File", ReadOnly, File, &["path"], false, true),
        // Shell / Job tools (5)
        ToolSpec::builtin("run_command", "Shell", Mutating, Shell, &["cwd"], true, false),
        ToolSpec::builtin("start_job", "Shell", Mutating, Shell, &["cwd"], true, false),
        ToolSpec::builtin("get_job_output", "Shell", ReadOnly, None, &[], false, true),
        ToolSpec::builtin("list_jobs", "Shell", ReadOnly, None, &[], false, true),
        ToolSpec::builtin("stop_job", "Shell", Mutating, None, &[], true, false),
        // Screen / Window tools (8)
        ToolSpec::builtin(
            "take_screenshot",
            "Screen",
            ReadOnly,
            Gui,
            &["window_title"],
            false,
            true,
        ),
        ToolSpec::builtin("get_screen_info", "Screen", ReadOnly, None, &[], false, true),
        ToolSpec::builtin("list_windows", "Window", ReadOnly, None, &[], false, true),
        ToolSpec::builtin(
            "focus_window",
            "Window",
            Mutating,
            App,
            &["title_filter"],
            false,
            false,
        ),
        ToolSpec::builtin(
            "close_window",
            "Window",
            Mutating,
            App,
            &["title_filter"],
            false,
            false,
        ),
        ToolSpec::builtin(
            "wait_for_window",
            "Window",
            ReadOnly,
            App,
            &["title_filter"],
            false,
            true,
        ),
        ToolSpec::builtin(
            "resize_move_window",
            "Window",
            Mutating,
            App,
            &["title_filter"],
            false,
            false,
        ),
        ToolSpec::builtin(
            "set_window_state",
            "Window",
            Mutating,
            App,
            &["title_filter"],
            false,
            false,
        ),
        // Mouse / Keyboard / Input (7)
        ToolSpec::builtin("mouse_move", "Mouse", Mutating, Gui, &[], false, false),
        ToolSpec::builtin("mouse_click", "Mouse", Mutating, Gui, &[], false, false),
        ToolSpec::builtin("mouse_drag", "Mouse", Mutating, Gui, &[], false, false),
        ToolSpec::builtin("mouse_scroll", "Mouse", Mutating, Gui, &[], false, false),
        ToolSpec::builtin("type_text", "Keyboard", Mutating, Gui, &[], false, false),
        ToolSpec::builtin("press_key", "Keyboard", Mutating, Gui, &[], false, false),
        ToolSpec::builtin("clipboard", "Keyboard", ReadOnly, None, &[], false, true),
        // GUI / UIA + sleep (3)
        ToolSpec::builtin("inspect_ui", "GUI / UIA", ReadOnly, Gui, &["window_title"], false, true),
        ToolSpec::builtin(
            "click_element",
            "GUI / UIA",
            Mutating,
            Gui,
            &["window_title"],
            true,
            false,
        ),
        ToolSpec::builtin("sleep_seconds", "Window", ReadOnly, None, &[], false, true),
        // Productivity (5)
        ToolSpec::builtin("notify_user", "Productivity", Mutating, None, &[], true, false),
        ToolSpec::builtin("memory_read", "Productivity", ReadOnly, File, &[], false, true),
        ToolSpec::builtin("memory_write", "Productivity", Mutating, File, &[], true, false),
        ToolSpec::builtin("clipboard_history", "Keyboard", ReadOnly, None, &[], false, true),
        ToolSpec::builtin("clipboard_image", "Keyboard", ReadOnly, None, &[], false, true),
        // Browser (6)
        ToolSpec::builtin("browser_open", "Browser", Mutating, Network, &[], false, false),
        ToolSpec::builtin("browser_click", "Browser", Mutating, Network, &[], false, false),
        ToolSpec::builtin("browser_type", "Browser", Mutating, Network, &[], false, false),
        ToolSpec::builtin("browser_read", "Browser", ReadOnly, Network, &[], false, true),
        ToolSpec::builtin("browser_screenshot", "Browser", ReadOnly, Network, &[], false, true),
        ToolSpec::builtin("browser_close", "Browser", Mutating, Network, &[], false, false),
        // Git (4)
        ToolSpec::builtin("git_status", "Git", ReadOnly, File, &["repo_path"], false, true),
        ToolSpec::builtin("git_diff", "Git", ReadOnly, File, &["repo_path"], false, true),
        ToolSpec::builtin("git_branch", "Git", Mutating, File, &["repo_path"], true, false),
        ToolSpec::builtin("git_commit", "Git", Mutating, File, &["repo_path"], true, false),
        // Obsidian (4)
        ToolSpec::builtin("obsidian_list", "Obsidian", ReadOnly, File, &["path"], false, true),
        ToolSpec::builtin("obsidian_search", "Obsidian", ReadOnly, File, &["query"], false, true),
        ToolSpec::builtin("obsidian_read", "Obsidian", ReadOnly, File, &["path"], false, true),
        ToolSpec::builtin("obsidian_write", "Obsidian", Mutating, File, &["path"], true, false),
        // Context / Prompts (3)
        ToolSpec::builtin("agent_bootstrap", "Context", ReadOnly, None, &[], false, true),
        ToolSpec::builtin("prompt_list", "Context", ReadOnly, None, &[], false, true),
        ToolSpec::builtin("prompt_get", "Context", ReadOnly, None, &[], false, true),
    ]
}

static REGISTRY: LazyLock<RwLock<RegistryState>> = LazyLock::new(|| {
    let mut tools = HashMap::new();
    let mut order = Vec::new();
    for spec in builtin_specs() {
        order.push(spec.name.clone());
        tools.insert(spec.name.clone(), spec);
    }
    RwLock::new(RegistryState {
        tools,
        order,
        external_servers: HashMap::new(),
    })
});

pub struct ToolRegistry;

impl ToolRegistry {
    pub fn get(name: &str) -> Option<ToolSpec> {
        REGISTRY.read().tools.get(name).cloned()
    }

    pub fn is_registered(name: &str) -> bool {
        REGISTRY.read().tools.contains_key(name)
    }

    pub fn get_risk_tier(name: &str) -> Option<RiskTier> {
        REGISTRY.read().tools.get(name).map(|t| t.risk_tier)
    }

    pub fn get_scope_kind(name: &str) -> Option<ScopeKind> {
        REGISTRY.read().tools.get(name).map(|t| t.scope_kind)
    }

    pub fn list_all() -> Vec<ToolSpec> {
        let reg = REGISTRY.read();
        reg.order
            .iter()
            .filter_map(|k| reg.tools.get(k).cloned())
            .collect()
    }

    pub fn list_by_risk(tier: RiskTier) -> Vec<ToolSpec> {
        Self::list_all()
            .into_iter()
            .filter(|t| t.risk_tier == tier)
            .collect()
    }

    pub fn list_by_source(source: &str) -> Vec<ToolSpec> {
        Self::list_all()
            .into_iter()
            .filter(|t| t.source == source)
            .collect()
    }

    pub fn builtin_count() -> usize {
        Self::list_by_source("builtin").len()
    }

    pub fn register_external_tools(
        server_id: &str,
        tool_names: &[String],
        enabled: bool,
        server_config: serde_json::Value,
    ) -> usize {
        let mut reg = REGISTRY.write();
        // Remove previous entries for this server id first so updates stay clean
        if let Some(prev) = reg.external_servers.remove(server_id) {
            for tname in prev.tool_names {
                reg.tools.remove(&tname);
                reg.order.retain(|k| k != &tname);
            }
        }
        let mut registered = 0usize;
        let mut entry = ExternalServerEntry {
            enabled,
            config: server_config,
            tool_names: Vec::new(),
        };
        for name in tool_names {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                continue;
            }
            let prefixed = if trimmed.starts_with(&format!("{server_id}__")) {
                trimmed.to_string()
            } else {
                format!("{server_id}__{trimmed}")
            };
            if reg.tools.contains_key(&prefixed) {
                continue;
            }
            let spec = ToolSpec {
                name: prefixed.clone(),
                category: "External MCP".to_string(),
                risk_tier: RiskTier::Mutating,
                scope_kind: ScopeKind::External,
                path_args: Vec::new(),
                mutates_state: false,
                source: "external_mcp".to_string(),
                external_server_id: Some(server_id.to_string()),
                read_only_hint: !enabled,
            };
            reg.order.push(prefixed.clone());
            reg.tools.insert(prefixed.clone(), spec);
            entry.tool_names.push(prefixed);
            registered += 1;
        }
        reg.external_servers.insert(server_id.to_string(), entry);
        registered
    }

    pub fn unregister_external_server(server_id: &str) -> usize {
        let mut reg = REGISTRY.write();
        let Some(srv) = reg.external_servers.remove(server_id) else {
            return 0;
        };
        let mut removed = 0;
        for tname in srv.tool_names {
            if reg.tools.remove(&tname).is_some() {
                removed += 1;
            }
            reg.order.retain(|k| k != &tname);
        }
        removed
    }

    pub fn set_external_server_enabled(server_id: &str, enabled: bool) -> bool {
        let mut reg = REGISTRY.write();
        let Some(srv) = reg.external_servers.get_mut(server_id) else {
            return false;
        };
        srv.enabled = enabled;
        let tnames = srv.tool_names.clone();
        for tname in tnames {
            if let Some(spec) = reg.tools.get_mut(&tname) {
                spec.read_only_hint = !enabled;
            }
        }
        true
    }

    pub fn is_external_server_enabled(server_id: &str) -> bool {
        REGISTRY
            .read()
            .external_servers
            .get(server_id)
            .map(|e| e.enabled)
            .unwrap_or(false)
    }

    pub fn list_external_servers() -> HashMap<String, ExternalServerEntry> {
        REGISTRY.read().external_servers.clone()
    }

    pub fn get_external_tool_names(server_id: &str) -> Vec<String> {
        REGISTRY
            .read()
            .external_servers
            .get(server_id)
            .map(|s| s.tool_names.clone())
            .unwrap_or_default()
    }

    pub fn clear_all_external() -> usize {
        let mut reg = REGISTRY.write();
        let mut removed = 0;
        let server_ids: Vec<String> = reg.external_servers.keys().cloned().collect();
        for sid in server_ids {
            if let Some(srv) = reg.external_servers.remove(&sid) {
                for tname in srv.tool_names {
                    if reg.tools.remove(&tname).is_some() {
                        removed += 1;
                    }
                    reg.order.retain(|k| k != &tname);
                }
            }
        }
        removed
    }
}

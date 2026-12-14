use crate::text_input::GpaInput;
use crate::theme::Theme;
use gpa_core::admin_server;
use gpa_core::agent_brain;
use gpa_core::capabilities;
use gpa_core::config;
use gpa_core::i18n;
use gpa_core::lifecycle;
use gpa_core::mcp_bridge;
use gpa_core::oauth;
use gpa_core::platform;
use gpa_core::profiles;
use gpa_core::security;
use gpa_core::supervisor;
use gpa_core::tool_registry::ToolRegistry;
use gpa_core::watchdog;
use gpui::{
    Context, Entity, Render, SharedString, Window, div, prelude::*, px, rgb,
};
use serde_json::{Map, Value, json};
use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Dashboard,
    Approvals,
    Tools,
    Security,
    Workspace,
    Settings,
    Logs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolsSub {
    Builtin,
    McpExt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecuritySub {
    Profiles,
    Guardrails,
    OAuth,
    Undo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceSub {
    Prompts,
    Tasks,
    Gallery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogsSub {
    System,
    Audit,
    Stats,
    Doctor,
}

pub struct GpaApp {
    pub base_dir: Arc<PathBuf>,
    pub theme: Theme,
    pub lang: &'static str,
    pub authenticated: bool,
    pub totp_required: bool,
    pub show_token_plain: bool,
    pub login_error: String,

    pub tab: Tab,
    pub tools_sub: ToolsSub,
    pub sec_sub: SecuritySub,
    pub ws_sub: WorkspaceSub,
    pub logs_sub: LogsSub,

    pub emergency_armed: bool,
    pub toast: Option<(String, bool, Instant)>, // (msg, is_err, expires)
    pub restart_banner_keys: Vec<String>,
    pub selected_disk_idx: usize,
    pub selected_tool_cat: String,
    pub selected_log_file: String,
    pub log_live: bool,
    pub public_probe_status: Option<String>,
    pub mcp_test_output: String,
    pub undo_diff_text: String,
    pub job_tail_output: String,
    pub totp_pending_secret: Option<String>,
    pub totp_pending_uri: Option<String>,
    pub tailscale_status_json: String,

    // Cached live data
    pub cfg: Value,
    pub caps: capabilities::PlatformCapabilities,
    pub cpu_history: VecDeque<f32>,
    pub ram_history: VecDeque<f32>,
    pub cur_sys: Value,
    pub watchdog_alive: bool,
    pub heartbeat_age: Option<f64>,
    pub mcp_alive: bool,
    pub public_url: String,
    pub autostart: Value,
    pub approvals: Vec<Value>,
    pub pending_count: usize,
    pub audit_entries: Vec<Value>,
    pub system_log_lines: Vec<String>,
    pub profiles_data: Value,
    pub open_apps: Vec<String>,
    pub ext_servers: Vec<Value>,
    pub undo_items: Vec<Value>,
    pub oauth_summary: Value,
    pub prompts_list: Vec<Value>,
    pub tasks_list: Vec<Value>,
    pub templates_list: Vec<Value>,
    pub shots_list: Vec<Value>,
    pub jobs_list: Vec<Value>,
    pub recent_cmds: Vec<Value>,
    pub tool_stats: Value,
    pub doctor_report: Option<Value>,
    pub migration_pending: bool,
    pub migration_preview: Option<Value>,
    pub agent_rules_persona: String,

    // Inputs
    pub inp_login_token: Entity<GpaInput>,
    pub inp_login_totp: Entity<GpaInput>,
    pub inp_global_search: Entity<GpaInput>,
    pub inp_tools_search: Entity<GpaInput>,
    pub inp_ext_id: Entity<GpaInput>,
    pub inp_ext_name: Entity<GpaInput>,
    pub inp_ext_transport: Entity<GpaInput>,
    pub inp_ext_cmd: Entity<GpaInput>,
    pub inp_ext_args: Entity<GpaInput>,
    pub inp_ext_url: Entity<GpaInput>,
    pub inp_prof_name: Entity<GpaInput>,
    pub inp_prof_desc: Entity<GpaInput>,
    pub inp_scope_projects: Entity<GpaInput>,
    pub inp_scope_apps: Entity<GpaInput>,
    pub inp_sec_allow: Entity<GpaInput>,
    pub inp_sec_deny: Entity<GpaInput>,
    pub inp_sec_cmd_deny: Entity<GpaInput>,
    pub inp_rl_min: Entity<GpaInput>,
    pub inp_rl_hour: Entity<GpaInput>,
    pub inp_rl_day: Entity<GpaInput>,
    pub inp_apr_timeout: Entity<GpaInput>,
    pub inp_undo_max: Entity<GpaInput>,
    pub inp_totp_verify: Entity<GpaInput>,
    pub inp_oauth_pw: Entity<GpaInput>,
    pub inp_prm_title: Entity<GpaInput>,
    pub inp_prm_tags: Entity<GpaInput>,
    pub inp_prm_text: Entity<GpaInput>,
    pub inp_memory: Entity<GpaInput>,
    pub inp_rules: Entity<GpaInput>,
    pub inp_task_name: Entity<GpaInput>,
    pub inp_task_cmd: Entity<GpaInput>,
    pub inp_task_val: Entity<GpaInput>,
    pub inp_tpl_name: Entity<GpaInput>,
    pub inp_tpl_cmd: Entity<GpaInput>,
    pub inp_audit_q: Entity<GpaInput>,
    // Settings inputs
    pub inp_set_name: Entity<GpaInput>,
    pub inp_set_host: Entity<GpaInput>,
    pub inp_set_port: Entity<GpaInput>,
    pub inp_set_idle: Entity<GpaInput>,
    pub inp_set_max_out: Entity<GpaInput>,
    pub inp_set_tunnel_mode: Entity<GpaInput>,
    pub inp_set_target_port: Entity<GpaInput>,
    pub inp_set_expose: Entity<GpaInput>,
    pub inp_set_https_port: Entity<GpaInput>,
    pub inp_set_admin_port: Entity<GpaInput>,
    pub inp_set_session_min: Entity<GpaInput>,
    pub inp_set_audit_max: Entity<GpaInput>,
    pub inp_set_obs_vault: Entity<GpaInput>,
    pub inp_set_obs_export: Entity<GpaInput>,
}

impl GpaApp {
    pub fn new(base_dir: PathBuf, cx: &mut Context<Self>) -> Self {
        let base = Arc::new(base_dir);
        let theme = Theme::dark();
        let cfg_val = config::load_from(&base, true);
        let caps = capabilities::get_platform_capabilities();
        let rules = agent_brain::load_rules(&base);
        let mem_name = config::get_str(&cfg_val, "features.memory_file", "memory.md");
        let mem_content = fs::read_to_string(base.join(&mem_name)).unwrap_or_default();
        let rules_content = rules
            .get("content")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let persona = rules
            .get("persona")
            .and_then(|v| v.as_str())
            .unwrap_or("coding")
            .to_string();

        let mk = |cx: &mut Context<Self>, ph: &str, init: &str, pw: bool, ml: bool| {
            let ph_s = ph.to_string();
            let in_s = init.to_string();
            cx.new(move |icx| {
                let inp = GpaInput::new(icx, ph_s, in_s, theme);
                inp.with_password(pw).with_multiline(ml)
            })
        };

        let join_arr = |ptr: &str| {
            cfg_val
                .pointer(ptr)
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default()
        };

        let has_admin_tok = !config::read_token_file(
            &base,
            &config::get_str(&cfg_val, "admin.token_file", "admin-token.txt"),
        )
        .is_empty();

        let mut app = Self {
            base_dir: base.clone(),
            theme,
            lang: "en",
            // When launched locally as native desktop app with no configured token yet, allow direct local access after notice; otherwise show login screen.
            authenticated: !has_admin_tok,
            totp_required: oauth::is_totp_required(&base),
            show_token_plain: false,
            login_error: String::new(),

            tab: Tab::Dashboard,
            tools_sub: ToolsSub::Builtin,
            sec_sub: SecuritySub::Profiles,
            ws_sub: WorkspaceSub::Prompts,
            logs_sub: LogsSub::System,

            emergency_armed: false,
            toast: None,
            restart_banner_keys: Vec::new(),
            selected_disk_idx: 0,
            selected_tool_cat: "All".to_string(),
            selected_log_file: "server.out.log".to_string(),
            log_live: true,
            public_probe_status: None,
            mcp_test_output: String::new(),
            undo_diff_text: String::new(),
            job_tail_output: String::new(),
            totp_pending_secret: None,
            totp_pending_uri: None,
            tailscale_status_json: String::new(),

            cfg: cfg_val.clone(),
            caps,
            cpu_history: VecDeque::new(),
            ram_history: VecDeque::new(),
            cur_sys: json!({}),
            watchdog_alive: false,
            heartbeat_age: None,
            mcp_alive: false,
            public_url: String::new(),
            autostart: platform::autostart_status(&base),
            approvals: Vec::new(),
            pending_count: 0,
            audit_entries: Vec::new(),
            system_log_lines: Vec::new(),
            profiles_data: profiles::list_profiles(&base),
            open_apps: Vec::new(),
            ext_servers: mcp_bridge::load_servers(&base),
            undo_items: security::list_undo(&base),
            oauth_summary: oauth::list_grants_summary(&base),
            prompts_list: gpa_core::tools::context::load_prompts(&base),
            tasks_list: security::read_json_retry(&watchdog::tasks_file(&base), json!([]))
                .as_array()
                .cloned()
                .unwrap_or_default(),
            templates_list: security::read_json_retry(&base.join("templates.json"), json!([]))
                .as_array()
                .cloned()
                .unwrap_or_default(),
            shots_list: Vec::new(),
            jobs_list: supervisor::get_supervisor(&base).list_jobs(50),
            recent_cmds: Vec::new(),
            tool_stats: admin_server::tool_usage_stats(&base, 7),
            doctor_report: None,
            migration_pending: config::is_migration_pending(&base),
            migration_preview: config::get_migration_preview(&base),
            agent_rules_persona: persona,

            inp_login_token: mk(cx, "Paste admin token from admin-token.txt...", "", true, false),
            inp_login_totp: mk(cx, "6-digit TOTP code", "", false, false),
            inp_global_search: mk(cx, "Search tools (Enter)...", "", false, false),
            inp_tools_search: mk(cx, "Filter tools...", "", false, false),
            inp_ext_id: mk(cx, "e.g. obsidian_local", "", false, false),
            inp_ext_name: mk(cx, "Display name", "", false, false),
            inp_ext_transport: mk(cx, "stdio | http | sse", "stdio", false, false),
            inp_ext_cmd: mk(cx, "e.g. npx or node", "", false, false),
            inp_ext_args: mk(cx, "Space-separated args", "", false, false),
            inp_ext_url: mk(cx, "https://...", "", false, false),
            inp_prof_name: mk(cx, "Profile name", "", false, false),
            inp_prof_desc: mk(cx, "Description (optional)", "", false, false),
            inp_scope_projects: mk(
                cx,
                "One folder per line",
                &join_arr("/security/access_scope/allowed_projects"),
                false,
                true,
            ),
            inp_scope_apps: mk(
                cx,
                "One app/window name per line",
                &join_arr("/security/access_scope/allowed_apps"),
                false,
                true,
            ),
            inp_sec_allow: mk(cx, "Path allowlist (one per line)", &join_arr("/security/path_allowlist"), false, true),
            inp_sec_deny: mk(cx, "Path denylist (one per line)", &join_arr("/security/path_denylist"), false, true),
            inp_sec_cmd_deny: mk(cx, "Command denylist regexes (one per line)", &join_arr("/security/command_denylist_regex"), false, true),
            inp_rl_min: mk(cx, "60", &config::get_i64(&cfg_val, "security.rate_limit.per_minute", 60).to_string(), false, false),
            inp_rl_hour: mk(cx, "300", &config::get_i64(&cfg_val, "security.rate_limit.per_hour", 300).to_string(), false, false),
            inp_rl_day: mk(cx, "2000", &config::get_i64(&cfg_val, "security.rate_limit.per_day", 2000).to_string(), false, false),
            inp_apr_timeout: mk(cx, "8", &config::get_i64(&cfg_val, "security.approval_timeout_seconds", 8).to_string(), false, false),
            inp_undo_max: mk(cx, "20", &config::get_i64(&cfg_val, "security.undo_max_snapshots", 20).to_string(), false, false),
            inp_totp_verify: mk(cx, "6-digit verify code", "", false, false),
            inp_oauth_pw: mk(cx, "New OAuth password (min 8 chars)", "", true, false),
            inp_prm_title: mk(cx, "Prompt title", "", false, false),
            inp_prm_tags: mk(cx, "tag1, tag2", "", false, false),
            inp_prm_text: mk(cx, "Prompt content...", "", false, true),
            inp_memory: mk(cx, "Persistent memory.md content...", &mem_content, false, true),
            inp_rules: mk(cx, "AGENT_RULES.md content...", &rules_content, false, true),
            inp_task_name: mk(cx, "Task name", "", false, false),
            inp_task_cmd: mk(cx, "Shell command", "", false, false),
            inp_task_val: mk(cx, "Interval min or HH:MM", "60", false, false),
            inp_tpl_name: mk(cx, "Template name", "", false, false),
            inp_tpl_cmd: mk(cx, "Command with {{var}}", "", false, false),
            inp_audit_q: mk(cx, "Search audit logs...", "", false, false),
            inp_set_name: mk(cx, "Node name (blank = OS default)", &config::get_str(&cfg_val, "server.name", ""), false, false),
            inp_set_host: mk(cx, "127.0.0.1", &config::get_str(&cfg_val, "server.host", "127.0.0.1"), false, false),
            inp_set_port: mk(cx, "8767", &config::get_i64(&cfg_val, "server.port", 8767).to_string(), false, false),
            inp_set_idle: mk(cx, "1800", &config::get_i64(&cfg_val, "server.session_idle_timeout", 1800).to_string(), false, false),
            inp_set_max_out: mk(cx, "50000", &config::get_i64(&cfg_val, "server.max_output_chars", 50000).to_string(), false, false),
            inp_set_tunnel_mode: mk(cx, "tailscale | cloudflare | none", &config::get_str(&cfg_val, "tunnel.mode", "tailscale"), false, false),
            inp_set_target_port: mk(cx, "8767", &config::get_i64(&cfg_val, "tunnel.target_port", 8767).to_string(), false, false),
            inp_set_expose: mk(cx, "private | public", &config::get_str(&cfg_val, "tunnel.expose", "private"), false, false),
            inp_set_https_port: mk(cx, "443 | 8443 | 10000", &config::get_i64(&cfg_val, "tunnel.https_port", 443).to_string(), false, false),
            inp_set_admin_port: mk(cx, "8768", &config::get_i64(&cfg_val, "admin.port", 8768).to_string(), false, false),
            inp_set_session_min: mk(cx, "120", &config::get_i64(&cfg_val, "admin.session_minutes", 120).to_string(), false, false),
            inp_set_audit_max: mk(cx, "10485760", &config::get_i64(&cfg_val, "logging.audit_max_bytes", 10_485_760).to_string(), false, false),
            inp_set_obs_vault: mk(cx, "Obsidian vault path", &config::get_str(&cfg_val, "features.obsidian_vault_dir", ""), false, false),
            inp_set_obs_export: mk(cx, "Obsidian export path", &config::get_str(&cfg_val, "features.obsidian_export_dir", ""), false, false),
        };

        // Wire enter-to-submit callbacks
        let view_weak = cx.weak_entity();
        app.inp_login_token.update(cx, |inp, _| {
            let vw = view_weak.clone();
            inp.on_submit = Some(Box::new(move |app_cx| {
                let _ = vw.update(app_cx, |this, cx| this.attempt_login(cx));
            }));
        });
        app.inp_global_search.update(cx, |inp, _| {
            let vw = view_weak.clone();
            inp.on_submit = Some(Box::new(move |app_cx| {
                let _ = vw.update(app_cx, |this, cx| {
                    let q = this.inp_global_search.read(cx).value();
                    this.inp_tools_search.update(cx, |ti, tcx| ti.set_value(q, tcx));
                    this.tab = Tab::Tools;
                    this.tools_sub = ToolsSub::Builtin;
                    cx.notify();
                });
            }));
        });

        app.refresh_all(cx);

        // Background 2s telemetry & log polling loop
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(2)).await;
                let ok = this.update(cx, |app, cx| {
                    app.poll_live_tick(cx);
                });
                if ok.is_err() {
                    break;
                }
            }
        })
        .detach();

        app
    }

    pub fn notify_toast(&mut self, msg: impl Into<String>, is_err: bool, cx: &mut Context<Self>) {
        self.toast = Some((msg.into(), is_err, Instant::now() + Duration::from_secs(4)));
        cx.notify();
    }

    pub fn toggle_theme(&mut self, cx: &mut Context<Self>) {
        self.theme = if self.theme.is_dark {
            Theme::light()
        } else {
            Theme::dark()
        };
        let t = self.theme;
        for inp in self.all_inputs() {
            inp.update(cx, |i, icx| i.set_theme(t, icx));
        }
        cx.notify();
    }

    pub fn cycle_lang(&mut self, cx: &mut Context<Self>) {
        let codes = ["en", "id", "zh", "ja", "es"];
        let idx = codes.iter().position(|c| *c == self.lang).unwrap_or(0);
        self.lang = codes[(idx + 1) % codes.len()];
        cx.notify();
    }

    fn all_inputs(&self) -> Vec<Entity<GpaInput>> {
        vec![
            self.inp_login_token.clone(),
            self.inp_login_totp.clone(),
            self.inp_global_search.clone(),
            self.inp_tools_search.clone(),
            self.inp_ext_id.clone(),
            self.inp_ext_name.clone(),
            self.inp_ext_transport.clone(),
            self.inp_ext_cmd.clone(),
            self.inp_ext_args.clone(),
            self.inp_ext_url.clone(),
            self.inp_prof_name.clone(),
            self.inp_prof_desc.clone(),
            self.inp_scope_projects.clone(),
            self.inp_scope_apps.clone(),
            self.inp_sec_allow.clone(),
            self.inp_sec_deny.clone(),
            self.inp_sec_cmd_deny.clone(),
            self.inp_rl_min.clone(),
            self.inp_rl_hour.clone(),
            self.inp_rl_day.clone(),
            self.inp_apr_timeout.clone(),
            self.inp_undo_max.clone(),
            self.inp_totp_verify.clone(),
            self.inp_oauth_pw.clone(),
            self.inp_prm_title.clone(),
            self.inp_prm_tags.clone(),
            self.inp_prm_text.clone(),
            self.inp_memory.clone(),
            self.inp_rules.clone(),
            self.inp_task_name.clone(),
            self.inp_task_cmd.clone(),
            self.inp_task_val.clone(),
            self.inp_tpl_name.clone(),
            self.inp_tpl_cmd.clone(),
            self.inp_audit_q.clone(),
            self.inp_set_name.clone(),
            self.inp_set_host.clone(),
            self.inp_set_port.clone(),
            self.inp_set_idle.clone(),
            self.inp_set_max_out.clone(),
            self.inp_set_tunnel_mode.clone(),
            self.inp_set_target_port.clone(),
            self.inp_set_expose.clone(),
            self.inp_set_https_port.clone(),
            self.inp_set_admin_port.clone(),
            self.inp_set_session_min.clone(),
            self.inp_set_audit_max.clone(),
            self.inp_set_obs_vault.clone(),
            self.inp_set_obs_export.clone(),
        ]
    }

    pub fn tr(&self, key: &str) -> &'static str {
        i18n::t(self.lang, key)
    }

    pub fn attempt_login(&mut self, cx: &mut Context<Self>) {
        let tok = self.inp_login_token.read(cx).value();
        let expected = config::read_token_file(
            &self.base_dir,
            &config::get_str(&self.cfg, "admin.token_file", "admin-token.txt"),
        );
        if expected.is_empty() || !security::constant_time_eq(tok.trim(), &expected) {
            self.login_error = "Invalid admin token.".to_string();
            cx.notify();
            return;
        }
        if oauth::is_totp_required(&self.base_dir) {
            let code = self.inp_login_totp.read(cx).value();
            let secret = security::load_totp_secret(&self.base_dir);
            if !security::totp_verify(&secret, &code, 1) {
                self.login_error = "Invalid 6-digit TOTP code.".to_string();
                cx.notify();
                return;
            }
        }
        self.login_error.clear();
        self.authenticated = true;
        self.inp_login_token.update(cx, |i, icx| i.set_value("", icx));
        self.inp_login_totp.update(cx, |i, icx| i.set_value("", icx));
        self.refresh_all(cx);
        self.notify_toast("Signed in to Gemini PC Agent", false, cx);
    }

    pub fn poll_live_tick(&mut self, cx: &mut Context<Self>) {
        if let Some((_, _, exp)) = &self.toast
            && Instant::now() >= *exp
        {
            self.toast = None;
        }
        let sample = platform::collect_system_sample();
        let cpu = sample.get("cpu_pct").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32;
        let ram = sample.get("ram_pct").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32;
        self.cpu_history.push_back(cpu);
        self.ram_history.push_back(ram);
        while self.cpu_history.len() > 30 {
            self.cpu_history.pop_front();
        }
        while self.ram_history.len() > 30 {
            self.ram_history.pop_front();
        }
        self.cur_sys = sample;

        let srv_port = config::get_i64(&self.cfg, "server.port", 8767) as u16;
        self.mcp_alive = watchdog::port_alive(srv_port);
        let hb = watchdog::read_heartbeat(&self.base_dir);
        let hb_ts = hb.get("ts").and_then(|v| v.as_f64()).unwrap_or(0.0);
        if hb_ts > 0.0 {
            let age = (security::now_secs() - hb_ts).max(0.0);
            self.heartbeat_age = Some(age);
            self.watchdog_alive = age < 90.0;
        } else {
            self.heartbeat_age = None;
            self.watchdog_alive = false;
        }

        let aprs = security::list_approvals(&self.base_dir);
        self.pending_count = aprs
            .iter()
            .filter(|i| i.get("status").and_then(|v| v.as_str()) == Some("pending"))
            .count();
        self.approvals = aprs;

        if self.log_live {
            self.refresh_logs_only();
        }
        cx.notify();
    }

    pub fn refresh_logs_only(&mut self) {
        let alog = supervisor::tail_log_file(&security::action_log_path(&self.base_dir), 120, 131_072);
        let mut entries = Vec::new();
        for line in alog.lines().rev() {
            if line.trim().is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix('[')
                && let Some((ts, after)) = rest.split_once(']')
                && let Some((tool, detail)) = after.split_once("::")
            {
                entries.push(json!({
                    "timestamp": ts.trim(),
                    "tool": tool.trim(),
                    "detail": security::sanitize_output(&self.base_dir, detail.trim()),
                }));
            } else {
                entries.push(json!({
                    "timestamp": "",
                    "tool": "log",
                    "detail": security::sanitize_output(&self.base_dir, line),
                }));
            }
        }
        self.audit_entries = entries;

        let sys_p = security::logs_dir(&self.base_dir).join(&self.selected_log_file);
        let txt = supervisor::tail_log_file(&sys_p, 150, 131_072);
        self.system_log_lines = txt
            .lines()
            .map(|l| security::sanitize_output(&self.base_dir, l))
            .collect();
    }

    pub fn refresh_all(&mut self, cx: &mut Context<Self>) {
        self.cfg = config::load_from(&self.base_dir, true);
        self.caps = capabilities::get_platform_capabilities();
        self.totp_required = oauth::is_totp_required(&self.base_dir);
        self.autostart = platform::autostart_status(&self.base_dir);
        self.public_url = fs::read_to_string(self.base_dir.join("public-url.txt"))
            .unwrap_or_default()
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        self.profiles_data = profiles::list_profiles(&self.base_dir);
        self.ext_servers = mcp_bridge::load_servers(&self.base_dir);
        self.undo_items = security::list_undo(&self.base_dir);
        self.oauth_summary = oauth::list_grants_summary(&self.base_dir);
        self.prompts_list = gpa_core::tools::context::load_prompts(&self.base_dir);
        self.tasks_list = security::read_json_retry(&watchdog::tasks_file(&self.base_dir), json!([]))
            .as_array()
            .cloned()
            .unwrap_or_default();
        self.templates_list = security::read_json_retry(&self.base_dir.join("templates.json"), json!([]))
            .as_array()
            .cloned()
            .unwrap_or_default();
        self.jobs_list = supervisor::get_supervisor(&self.base_dir).list_jobs(50);
        self.tool_stats = admin_server::tool_usage_stats(&self.base_dir, 7);
        self.migration_pending = config::is_migration_pending(&self.base_dir);
        self.migration_preview = config::get_migration_preview(&self.base_dir);
        self.refresh_shots();
        self.refresh_recent_cmds();
        self.poll_live_tick(cx);
    }

    pub fn refresh_shots(&mut self) {
        let dir = self.base_dir.join("shots");
        let mut items = Vec::new();
        if let Ok(rd) = fs::read_dir(&dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let ext = std::path::Path::new(&name)
                    .extension()
                    .map(|x| x.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp") {
                    continue;
                }
                if let Ok(m) = e.metadata() {
                    items.push(json!({
                        "name": name,
                        "path": e.path().to_string_lossy().into_owned(),
                        "size_kb": ((m.len() as f64 / 1024.0) * 10.0).round() / 10.0,
                    }));
                }
            }
        }
        items.sort_by(|a, b| {
            b.get("name")
                .and_then(|v| v.as_str())
                .cmp(&a.get("name").and_then(|v| v.as_str()))
        });
        items.truncate(60);
        self.shots_list = items;
    }

    pub fn refresh_recent_cmds(&mut self) {
        self.recent_cmds = self
            .audit_entries
            .iter()
            .filter(|e| {
                matches!(
                    e.get("tool").and_then(|v| v.as_str()),
                    Some("run_command") | Some("job_started")
                )
            })
            .take(25)
            .cloned()
            .collect();
    }

    pub fn set_tool_policy(&mut self, tool: &str, policy: &str, cx: &mut Context<Self>) {
        let mut c = config::load_from(&self.base_dir, true);
        if !c["security"]["tool_policy"].is_object() {
            c["security"]["tool_policy"] = json!({});
        }
        if let Some(m) = c["security"]["tool_policy"].as_object_mut() {
            if policy.is_empty() {
                m.remove(tool);
            } else {
                m.insert(tool.to_string(), json!(policy));
            }
        }
        match config::save_to(&self.base_dir, &c) {
            Ok(nc) => {
                self.cfg = nc;
                self.notify_toast(format!("Policy for {tool} -> {policy}"), false, cx);
            }
            Err(e) => self.notify_toast(format!("Save failed: {e}"), true, cx),
        }
    }

    pub fn apply_tool_preset(&mut self, preset: &str, cx: &mut Context<Self>) {
        let mut c = config::load_from(&self.base_dir, true);
        let mut tp = Map::new();
        match preset {
            "all_ask" => {
                for s in ToolRegistry::list_all() {
                    tp.insert(s.name, json!("ask"));
                }
            }
            "read_only" => {
                for s in ToolRegistry::list_all() {
                    tp.insert(s.name, json!(if s.read_only_hint { "allow" } else { "deny" }));
                }
            }
            "all_allow" => {
                for s in ToolRegistry::list_all() {
                    tp.insert(s.name, json!("allow"));
                }
            }
            _ => {}
        }
        c["security"]["tool_policy"] = Value::Object(tp);
        if let Ok(nc) = config::save_to(&self.base_dir, &c) {
            self.cfg = nc;
            self.notify_toast(format!("Applied preset: {preset}"), false, cx);
        }
    }

    pub fn set_default_policy(&mut self, pol: &str, cx: &mut Context<Self>) {
        // Safe patch (fixes legacy web UI bug that clobbered settings on partial PUT!)
        match config::patch_to(&self.base_dir, &json!({"security": {"default_policy": pol}})) {
            Ok(nc) => {
                self.cfg = nc;
                self.notify_toast(format!("Default policy set to {pol}"), false, cx);
            }
            Err(e) => self.notify_toast(format!("Failed: {e}"), true, cx),
        }
    }

    pub fn render_button(
        &self,
        label: impl Into<SharedString>,
        bg: gpui::Rgba,
        fg: gpui::Rgba,
        border: gpui::Rgba,
    ) -> gpui::Stateful<gpui::Div> {
        let lbl = label.into();
        div()
            .id(SharedString::from(format!("btn-{lbl}")))
            .px_3()
            .py_1p5()
            .rounded(px(9.0))
            .bg(bg)
            .border_1()
            .border_color(border)
            .text_xs()
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .text_color(fg)
            .cursor_pointer()
            .hover(|s| s.opacity(0.88))
            .child(lbl)
    }

    pub fn badge(
        &self,
        label: impl Into<SharedString>,
        bg: gpui::Rgba,
        fg: gpui::Rgba,
    ) -> gpui::Div {
        div()
            .px_2()
            .py_0p5()
            .rounded(px(999.0))
            .bg(bg)
            .text_xs()
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .text_color(fg)
            .child(label.into())
    }

    fn render_login(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let has_tok = !config::read_token_file(
            &self.base_dir,
            &config::get_str(&self.cfg, "admin.token_file", "admin-token.txt"),
        )
        .is_empty();
        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(t.bg)
            .text_color(t.text)
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .px_6()
                    .py_4()
                    .border_b_1()
                    .border_color(t.border)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(div().text_lg().font_weight(gpui::FontWeight::BOLD).text_color(t.accent_blue).child("✦"))
                            .child(div().font_weight(gpui::FontWeight::BOLD).child("Gemini PC Agent"))
                            .child(self.badge("127.0.0.1", t.muted_bg, t.muted)),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                self.render_button(
                                    format!("Lang: {}", self.lang.to_ascii_uppercase()),
                                    t.panel,
                                    t.text,
                                    t.border_strong,
                                )
                                .on_click(cx.listener(|this, _, _, cx| this.cycle_lang(cx))),
                            )
                            .child(
                                self.render_button(
                                    if t.is_dark { "Light" } else { "Dark" },
                                    t.panel,
                                    t.text,
                                    t.border_strong,
                                )
                                .on_click(cx.listener(|this, _, _, cx| this.toggle_theme(cx))),
                            ),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .p_6()
                    .child(
                        div()
                            .w(px(420.0))
                            .rounded(px(22.0))
                            .bg(t.card)
                            .border_1()
                            .border_color(t.border)
                            .overflow_hidden()
                            .shadow_lg()
                            .child(div().h(px(4.0)).w_full().bg(t.gemini_bar()))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap_3()
                                    .p_6()
                                    .child(div().text_xl().font_weight(gpui::FontWeight::BOLD).child("Welcome back"))
                                    .child(div().text_sm().text_color(t.muted).child(self.tr("login_sub")))
                                    .child(div().text_xs().font_weight(gpui::FontWeight::MEDIUM).text_color(t.text_2).child(self.tr("login_token_lbl")))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_1p5()
                                            .child(div().flex_1().child(self.inp_login_token.clone()))
                                            .child(
                                                self.render_button(
                                                    if self.show_token_plain { "Hide" } else { "Show" },
                                                    t.panel,
                                                    t.text_2,
                                                    t.border_strong,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.show_token_plain = !this.show_token_plain;
                                                    let pw = !this.show_token_plain;
                                                    this.inp_login_token.update(cx, |inp, icx| {
                                                        inp.password = pw;
                                                        icx.notify();
                                                    });
                                                    cx.notify();
                                                })),
                                            ),
                                    )
                                    .when(self.totp_required, |d| {
                                        d.child(div().text_xs().font_weight(gpui::FontWeight::MEDIUM).text_color(t.text_2).child(self.tr("login_totp_lbl")))
                                            .child(self.inp_login_totp.clone())
                                    })
                                    .when(!has_tok, |d| {
                                        d.child(self.badge("No admin-token.txt found — run setup/new-token", t.warn_bg, t.warn))
                                    })
                                    .when(!self.login_error.is_empty(), |d| {
                                        d.child(
                                            div()
                                                .px_3()
                                                .py_2()
                                                .rounded(px(10.0))
                                                .bg(t.danger_bg)
                                                .text_xs()
                                                .text_color(t.danger)
                                                .child(self.login_error.clone()),
                                        )
                                    })
                                    .child(
                                        div()
                                            .id("login-submit")
                                            .w_full()
                                            .py_2p5()
                                            .mt_2()
                                            .rounded(px(10.0))
                                            .bg(t.cta_grad())
                                            .flex()
                                            .justify_center()
                                            .cursor_pointer()
                                            .text_sm()
                                            .font_weight(gpui::FontWeight::BOLD)
                                            .text_color(rgb(0xFFFFFF))
                                            .hover(|s| s.opacity(0.92))
                                            .on_click(cx.listener(|this, _, _, cx| this.attempt_login(cx)))
                                            .child(self.tr("login_btn")),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .justify_between()
                                            .pt_2()
                                            .child(self.badge(
                                                if self.mcp_alive { "MCP: Online" } else { "MCP: Offline" },
                                                if self.mcp_alive { t.ok_bg } else { t.warn_bg },
                                                if self.mcp_alive { t.ok } else { t.warn },
                                            ))
                                            .child(div().text_xs().text_color(t.muted).child(format!("v{}", config::get_app_version(&self.base_dir)))),
                                    ),
                            ),
                    ),
            )
    }

    fn tab_header(&self) -> (&'static str, &'static str) {
        match self.tab {
            Tab::Dashboard => (self.tr("tab_dashboard_title"), self.tr("tab_dashboard_sub")),
            Tab::Approvals => (self.tr("tab_approvals_title"), self.tr("tab_approvals_sub")),
            Tab::Tools => (self.tr("tab_tools_title"), self.tr("tab_tools_sub")),
            Tab::Security => (self.tr("tab_security_title"), self.tr("tab_security_sub")),
            Tab::Workspace => (self.tr("tab_workspace_title"), self.tr("tab_workspace_sub")),
            Tab::Settings => (self.tr("tab_settings_title"), self.tr("tab_settings_sub")),
            Tab::Logs => (self.tr("tab_logs_title"), self.tr("tab_logs_sub")),
        }
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.theme;
        let nav_item = |id: &str, label: &str, target: Tab, badge_n: usize, cx: &mut Context<Self>| {
            let active = self.tab == target;
            div()
                .id(SharedString::from(format!("nav-{id}")))
                .flex()
                .items_center()
                .justify_between()
                .px_3()
                .py_2()
                .rounded(px(11.0))
                .bg(if active { t.accent_blue_bg } else { t.sidebar })
                .text_color(if active { t.accent_blue } else { t.text_2 })
                .text_sm()
                .font_weight(if active {
                    gpui::FontWeight::SEMIBOLD
                } else {
                    gpui::FontWeight::NORMAL
                })
                .cursor_pointer()
                .hover(|s| s.bg(t.muted_bg))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.tab = target;
                    this.emergency_armed = false;
                    cx.notify();
                }))
                .child(label.to_string())
                .when(badge_n > 0, |d| {
                    d.child(self.badge(badge_n.to_string(), t.accent_rose, rgb(0xFFFFFF)))
                })
        };

        let node_name = config::get_node_name(&self.cfg);
        div()
            .w(px(244.0))
            .h_full()
            .flex_shrink_0()
            .flex()
            .flex_col()
            .justify_between()
            .bg(t.sidebar)
            .border_r_1()
            .border_color(t.border)
            .p_3p5()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .px_2()
                            .pb_3()
                            .child(div().text_xl().text_color(t.accent_blue).child("✦"))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child("Gemini Agent"))
                                    .child(div().text_xs().text_color(t.muted).child(node_name)),
                            ),
                    )
                    .child(nav_item("dash", self.tr("nav_dashboard"), Tab::Dashboard, 0, cx))
                    .child(nav_item("apr", self.tr("nav_approvals"), Tab::Approvals, self.pending_count, cx))
                    .child(nav_item("tools", self.tr("nav_tools"), Tab::Tools, 0, cx))
                    .child(nav_item("sec", self.tr("nav_security"), Tab::Security, 0, cx))
                    .child(nav_item("ws", self.tr("nav_workspace"), Tab::Workspace, 0, cx))
                    .child(nav_item("logs", self.tr("nav_logs"), Tab::Logs, 0, cx))
                    .child(
                        div()
                            .mt_3()
                            .p_3()
                            .rounded(px(14.0))
                            .bg(t.card)
                            .border_1()
                            .border_color(t.border)
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(self.badge("LIVE", t.live_emerald_bg, t.live_emerald))
                                    .child(div().text_xs().text_color(t.muted).child("2s poll")),
                            )
                            .child(div().text_xs().text_color(t.text_2).child("Native GPUI Telemetry")),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1p5()
                    .child(nav_item("settings", self.tr("nav_settings"), Tab::Settings, 0, cx))
                    .child(
                        div()
                            .flex()
                            .gap_1p5()
                            .child(
                                self.render_button(
                                    if t.is_dark { "Light" } else { "Dark" },
                                    t.card,
                                    t.text_2,
                                    t.border,
                                )
                                .on_click(cx.listener(|this, _, _, cx| this.toggle_theme(cx))),
                            )
                            .child(
                                self.render_button(
                                    self.lang.to_ascii_uppercase(),
                                    t.card,
                                    t.text_2,
                                    t.border,
                                )
                                .on_click(cx.listener(|this, _, _, cx| this.cycle_lang(cx))),
                            )
                            .child(
                                self.render_button(
                                    self.tr("btn_logout"),
                                    t.card,
                                    t.danger,
                                    t.border,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.authenticated = false;
                                    cx.notify();
                                })),
                            ),
                    )
                    .child(
                        div()
                            .mt_1()
                            .p_2p5()
                            .rounded(px(12.0))
                            .bg(t.card)
                            .border_1()
                            .border_color(t.border)
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .w(px(30.0))
                                    .h(px(30.0))
                                    .rounded(px(999.0))
                                    .bg(t.accent_indigo_bg)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(t.accent_indigo)
                                    .child("PC"),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .child(div().text_xs().font_weight(gpui::FontWeight::SEMIBOLD).child("Local Admin"))
                                    .child(div().text_xs().text_color(t.muted).child("127.0.0.1")),
                            ),
                    ),
            )
    }
}

impl Render for GpaApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.authenticated {
            return self.render_login(window, cx).into_any_element();
        }
        let t = self.theme;
        let (title, sub) = self.tab_header();
        let scope_mode = config::get_str(&self.cfg, "security.access_scope.mode", "project");
        let projects_empty = self
            .cfg
            .pointer("/security/access_scope/allowed_projects")
            .and_then(|v| v.as_array())
            .map(|a| a.is_empty())
            .unwrap_or(true);
        let show_onboard = matches!(scope_mode.as_str(), "project" | "combined") && projects_empty;

        let body = match self.tab {
            Tab::Dashboard => self.render_dashboard(cx),
            Tab::Approvals => self.render_approvals(cx),
            Tab::Tools => self.render_tools(cx),
            Tab::Security => self.render_security(cx),
            Tab::Workspace => self.render_workspace(cx),
            Tab::Settings => self.render_settings(cx),
            Tab::Logs => self.render_logs(cx),
        };

        let toast_el = self.toast.as_ref().map(|(msg, is_err, _)| {
            div()
                .absolute()
                .bottom(px(18.0))
                .right(px(22.0))
                .px_4()
                .py_2p5()
                .rounded(px(12.0))
                .bg(if *is_err { t.danger_bg } else { t.card })
                .border_1()
                .border_color(if *is_err { t.danger } else { t.accent_blue })
                .shadow_lg()
                .text_xs()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(if *is_err { t.danger } else { t.text })
                .child(msg.clone())
        });

        div()
            .relative()
            .flex()
            .size_full()
            .bg(t.bg)
            .text_color(t.text)
            .child(self.render_sidebar(cx))
            .child(
                div()
                    .flex_1()
                    .h_full()
                    .flex()
                    .flex_col()
                    .overflow_hidden()
                    // Topbar
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .px_6()
                            .py_3p5()
                            .border_b_1()
                            .border_color(t.border)
                            .bg(t.bg)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .child(div().text_lg().font_weight(gpui::FontWeight::BOLD).child(title))
                                    .child(div().text_xs().text_color(t.muted).child(sub)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(div().w(px(200.0)).child(self.inp_global_search.clone()))
                                    .child(
                                        self.render_button(
                                            format!("Alerts ({})", self.pending_count),
                                            if self.pending_count > 0 { t.warn_bg } else { t.panel },
                                            if self.pending_count > 0 { t.warn } else { t.text_2 },
                                            t.border_strong,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.tab = Tab::Approvals;
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        self.render_button(
                                            if self.emergency_armed {
                                                "CONFIRM KILL?"
                                            } else {
                                                self.tr("btn_emergency")
                                            },
                                            if self.emergency_armed { t.danger } else { t.danger_bg },
                                            if self.emergency_armed { rgb(0xFFFFFF) } else { t.danger },
                                            t.danger,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            if !this.emergency_armed {
                                                this.emergency_armed = true;
                                                this.notify_toast("Click CONFIRM KILL? again to revoke OAuth, rotate token & stop agent.", true, cx);
                                                return;
                                            }
                                            this.emergency_armed = false;
                                            let r = oauth::revoke_all_grants(&this.base_dir, true, "emergency_kill");
                                            let _ = lifecycle::rotate_token_file(&this.base_dir, false, true);
                                            let _ = lifecycle::stop_agent(&this.base_dir);
                                            this.refresh_all(cx);
                                            this.notify_toast(format!("EMERGENCY KILL executed ({r} grants revoked)"), true, cx);
                                        })),
                                    ),
                            ),
                    )
                    // Scrollable main content
                    .child(
                        div()
                            .id("main-scroll")
                            .flex_1()
                            .overflow_y_scroll()
                            .p_5()
                            .flex()
                            .flex_col()
                            .gap_4()
                            .when(self.migration_pending, |d| {
                                let fp = self
                                    .migration_preview
                                    .as_ref()
                                    .and_then(|p| p.get("source_fingerprint"))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string();
                                d.child(
                                    div()
                                        .p_3p5()
                                        .rounded(px(12.0))
                                        .bg(t.warn_bg)
                                        .border_1()
                                        .border_color(t.warn)
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            div()
                                                .flex()
                                                .flex_col()
                                                .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).text_color(t.warn).child("Config v1 -> v2 Migration Pending (Fail-Closed Active)"))
                                                .child(div().text_xs().text_color(t.text_2).child("Backup will be saved before applying v2 defaults.")),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .gap_2()
                                                .child(
                                                    self.render_button("Accept v2", t.ok_bg, t.ok, t.ok)
                                                        .on_click(cx.listener(move |this, _, _, cx| {
                                                            match config::apply_migration_consent(&this.base_dir, "accept", Some(&fp)) {
                                                                Ok(_) => {
                                                                    this.refresh_all(cx);
                                                                    this.notify_toast("Migrated config to v2!", false, cx);
                                                                }
                                                                Err(e) => this.notify_toast(format!("{e}"), true, cx),
                                                            }
                                                        })),
                                                )
                                                .child(
                                                    self.render_button("Keep v1", t.card, t.text_2, t.border_strong)
                                                        .on_click(cx.listener(|this, _, _, cx| {
                                                            let _ = config::apply_migration_consent(&this.base_dir, "decline", None);
                                                            this.refresh_all(cx);
                                                            this.notify_toast("Kept v1 configuration", false, cx);
                                                        })),
                                                ),
                                        ),
                                )
                            })
                            .when(show_onboard, |d| {
                                d.child(
                                    div()
                                        .p_3()
                                        .rounded(px(12.0))
                                        .bg(t.accent_blue_bg)
                                        .border_1()
                                        .border_color(t.accent_blue)
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .child(div().text_xs().text_color(t.accent_blue).child("Access scope is 'project' with no allowed_projects configured. File/Git/Shell tools stay fail-closed until folders are added."))
                                        .child(
                                            self.render_button("Configure Scope", t.accent_blue, rgb(0xFFFFFF), t.accent_blue)
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.tab = Tab::Security;
                                                    this.sec_sub = SecuritySub::Profiles;
                                                    cx.notify();
                                                })),
                                        ),
                                )
                            })
                            .child(body),
                    ),
            )
            .children(toast_el)
            .into_any_element()
    }
}

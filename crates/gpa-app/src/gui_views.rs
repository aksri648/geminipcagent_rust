use crate::charts;
use crate::gui::{GpaApp, LogsSub, SecuritySub, ToolsSub, WorkspaceSub};
use gpa_core::admin_server;
use gpa_core::agent_brain;
use gpa_core::capabilities;
use gpa_core::config;
use gpa_core::doctor;
use gpa_core::file_io;
use gpa_core::lifecycle;
use gpa_core::mcp_bridge;
use gpa_core::oauth;
use gpa_core::platform;
use gpa_core::profiles;
use gpa_core::security;
use gpa_core::supervisor;
use gpa_core::tailscale;
use gpa_core::tool_registry::ToolRegistry;
use gpa_core::watchdog;
use gpui::{AnyElement, Context, SharedString, div, img, prelude::*, px, rgb};
use serde_json::{Map, Value, json};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

fn card_box(t: crate::theme::Theme) -> gpui::Div {
    div()
        .p_4()
        .rounded(px(16.0))
        .bg(t.card)
        .border_1()
        .border_color(t.border)
        .flex()
        .flex_col()
        .gap_3()
}

fn subtab_pill(
    id: &str,
    label: &str,
    active: bool,
    t: crate::theme::Theme,
) -> gpui::Stateful<gpui::Div> {
    div()
        .id(SharedString::from(format!("sub-{id}")))
        .px_3p5()
        .py_1p5()
        .rounded(px(999.0))
        .bg(if active { t.dark_cta_bg } else { t.panel })
        .border_1()
        .border_color(if active { t.dark_cta_bg } else { t.border_strong })
        .text_xs()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_color(if active { t.dark_cta_fg } else { t.text_2 })
        .cursor_pointer()
        .hover(|s| s.opacity(0.88))
        .child(label.to_string())
}

fn parse_lines(raw: String) -> Vec<Value> {
    raw.lines()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| Value::String(s.to_string()))
        .collect()
}

impl GpaApp {
    pub fn render_dashboard(&self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let auto_on = self
            .autostart
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let auto_backend = self
            .autostart
            .get("backend")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let srv_port = config::get_i64(&self.cfg, "server.port", 8767);
        let tmode = config::get_str(&self.cfg, "tunnel.mode", "tailscale");
        let texpose = config::get_str(&self.cfg, "tunnel.expose", "private");
        let smode = config::get_str(&self.cfg, "security.access_scope.mode", "project");
        let builtins = ToolRegistry::list_by_source("builtin");
        let avail_n = builtins
            .iter()
            .filter(|s| capabilities::is_tool_available(&s.name, &self.caps).0)
            .count();
        let visible_n = builtins
            .iter()
            .filter(|s| {
                capabilities::is_tool_available(&s.name, &self.caps).0
                    && security::effective_policy(&s.name, &self.cfg) != "deny"
            })
            .count();

        let cpu_cur = self.cur_sys.get("cpu_pct").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let ram_cur = self.cur_sys.get("ram_pct").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let ram_total = self.cur_sys.get("ram_total_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let ram_free = self.cur_sys.get("ram_free_gb").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let cpu_vals: Vec<f32> = self.cpu_history.iter().copied().collect();
        let ram_vals: Vec<f32> = self.ram_history.iter().copied().collect();
        let cpu_avg = if cpu_vals.is_empty() { 0.0 } else { cpu_vals.iter().sum::<f32>() / cpu_vals.len() as f32 };
        let cpu_peak = cpu_vals.iter().copied().fold(0.0f32, f32::max);

        let disks_map = self.cur_sys.get("disks").and_then(|v| v.as_object());
        let disk_keys: Vec<String> = disks_map.map(|m| m.keys().cloned().collect()).unwrap_or_default();
        let sel_idx = if disk_keys.is_empty() { 0 } else { self.selected_disk_idx.min(disk_keys.len() - 1) };
        let sel_disk = disk_keys
            .get(sel_idx)
            .and_then(|k| disks_map.and_then(|m| m.get(k)));
        let disk_free_pct = sel_disk.and_then(|d| d.get("free_pct")).and_then(|v| v.as_f64()).unwrap_or(0.0) as f32;
        let disk_used = sel_disk.and_then(|d| d.get("used_gb")).and_then(|v| v.as_f64()).unwrap_or(0.0);
        let disk_free = sel_disk.and_then(|d| d.get("free_gb")).and_then(|v| v.as_f64()).unwrap_or(0.0);
        let disk_total = sel_disk.and_then(|d| d.get("total_gb")).and_then(|v| v.as_f64()).unwrap_or(0.0);

        let cap_pill = |lbl: &str, ok: bool| {
            self.badge(
                lbl.to_string(),
                if ok { t.ok_bg } else { t.muted_bg },
                if ok { t.ok } else { t.muted },
            )
        };

        div()
            .flex()
            .flex_col()
            .gap_4()
            // Controls strip
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .p_3()
                    .rounded(px(14.0))
                    .bg(t.panel)
                    .border_1()
                    .border_color(t.border)
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_2()
                            .child(
                                self.render_button(
                                    format!("Autostart: {} ({auto_backend})", if auto_on { "ON" } else { "OFF" }),
                                    if auto_on { t.ok_bg } else { t.card },
                                    if auto_on { t.ok } else { t.text_2 },
                                    if auto_on { t.ok } else { t.border_strong },
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    match platform::set_autostart(&this.base_dir, !auto_on) {
                                        Ok(st) => {
                                            this.autostart = st;
                                            this.notify_toast(format!("Autostart set to {}", if !auto_on { "ON" } else { "OFF" }), false, cx);
                                        }
                                        Err(e) => this.notify_toast(format!("Autostart failed: {e}"), true, cx),
                                    }
                                })),
                            )
                            .child(
                                self.render_button(self.tr("btn_start"), t.ok_bg, t.ok, t.ok)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        match lifecycle::start_agent(&this.base_dir) {
                                            Ok(m) => {
                                                this.refresh_all(cx);
                                                this.notify_toast(m, false, cx);
                                            }
                                            Err(e) => this.notify_toast(format!("{e}"), true, cx),
                                        }
                                    })),
                            )
                            .child(
                                self.render_button("Restart MCP", t.accent_indigo_bg, t.accent_indigo, t.accent_indigo)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let ptxt = fs::read_to_string(security::logs_dir(&this.base_dir).join("server.pid")).unwrap_or_default();
                                        let pid: u32 = ptxt.trim().parse().unwrap_or(0);
                                        if pid > 0 && platform::pid_exists(pid) {
                                            let base = this.base_dir.clone();
                                            std::thread::spawn(move || { watchdog::graceful_stop_process(&base, pid, 8); });
                                            this.notify_toast(format!("Graceful MCP restart sentinel sent to PID {pid}"), false, cx);
                                        } else {
                                            this.notify_toast("MCP server PID not running", true, cx);
                                        }
                                    })),
                            )
                            .child(
                                self.render_button(self.tr("btn_stop"), t.danger_bg, t.danger, t.danger)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let _ = lifecycle::stop_agent(&this.base_dir);
                                        this.refresh_all(cx);
                                        this.notify_toast("Stopped agent processes", false, cx);
                                    })),
                            )
                            .child(
                                self.render_button(self.tr("btn_refresh"), t.card, t.text, t.border_strong)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.refresh_all(cx);
                                        this.notify_toast("Dashboard refreshed", false, cx);
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_1p5()
                            .child(self.badge(format!("{} / {}", self.caps.os_label, self.caps.display_server), t.muted_bg, t.text_2))
                            .child(self.badge(format!("v{}", config::get_app_version(&self.base_dir)), t.accent_indigo_bg, t.accent_indigo))
                            .child(cap_pill("UIA", self.caps.uia))
                            .child(cap_pill("Screen", self.caps.screenshot))
                            .child(cap_pill("Clip", self.caps.clipboard))
                            .child(cap_pill("Input", self.caps.mouse_keyboard))
                            .child(cap_pill("Win", self.caps.window_management))
                            .child(cap_pill("Browser", self.caps.browser)),
                    ),
            )
            // 4 KPI Cards
            .child(
                div()
                    .grid()
                    .grid_cols(4)
                    .gap_3p5()
                    .child(
                        card_box(t)
                            .child(div().flex().justify_between().child(div().text_xs().text_color(t.muted).child(self.tr("card_mcp"))).child(self.badge(format!("{visible_n}/{avail_n} tools"), t.accent_blue_bg, t.accent_blue)))
                            .child(div().text_2xl().font_weight(gpui::FontWeight::BOLD).text_color(if self.mcp_alive { t.ok } else { t.warn }).child(if self.mcp_alive { "Online" } else { "Offline" }))
                            .child(div().text_xs().text_color(t.muted).child(format!("127.0.0.1:{srv_port} · {} builtins", builtins.len()))),
                    )
                    .child(
                        card_box(t)
                            .child(div().flex().justify_between().child(div().text_xs().text_color(t.muted).child(self.tr("card_watchdog"))).child(self.badge(if self.watchdog_alive { "ALIVE" } else { "IDLE" }, if self.watchdog_alive { t.ok_bg } else { t.warn_bg }, if self.watchdog_alive { t.ok } else { t.warn })))
                            .child(div().text_2xl().font_weight(gpui::FontWeight::BOLD).child(if self.watchdog_alive { "Running" } else { "Stopped" }))
                            .child(div().text_xs().text_color(t.muted).child(match self.heartbeat_age {
                                Some(a) => format!("Heartbeat {a:.1}s ago"),
                                None => "No heartbeat yet".to_string(),
                            })),
                    )
                    .child(
                        card_box(t)
                            .child(div().flex().justify_between().child(div().text_xs().text_color(t.muted).child(self.tr("card_tunnel"))).child(self.badge(format!("{tmode} · {texpose}"), t.accent_purple_bg, t.accent_purple)))
                            .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(if self.public_url.is_empty() { "Local only".to_string() } else { self.public_url.clone() }))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .child(div().text_xs().text_color(t.muted).child(self.public_probe_status.clone().unwrap_or_else(|| "Unchecked".to_string())))
                                    .child(
                                        self.render_button("Check", t.panel, t.text_2, t.border_strong)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let ts = tailscale::get_live_status(&this.base_dir);
                                                this.public_probe_status = Some(
                                                    ts.get("port_status")
                                                        .and_then(|v| v.as_str())
                                                        .or_else(|| ts.get("reason").and_then(|v| v.as_str()))
                                                        .unwrap_or("unknown")
                                                        .to_string(),
                                                );
                                                cx.notify();
                                            })),
                                    ),
                            ),
                    )
                    .child(
                        card_box(t)
                            .child(div().flex().justify_between().child(div().text_xs().text_color(t.muted).child(self.tr("card_autostart"))).child(self.badge(if auto_on { "AUTO ON" } else { "AUTO OFF" }, if auto_on { t.ok_bg } else { t.muted_bg }, if auto_on { t.ok } else { t.muted })))
                            .child(div().text_2xl().font_weight(gpui::FontWeight::BOLD).child(smode.to_ascii_uppercase()))
                            .child(div().text_xs().text_color(t.muted).child(format!(
                                "Projects: {} · Apps: {}",
                                self.cfg.pointer("/security/access_scope/allowed_projects").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
                                self.cfg.pointer("/security/access_scope/allowed_apps").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
                            ))),
                    ),
            )
            // Charts row: CPU/RAM Sparklines + Disk Donut Ring
            .child(
                div()
                    .flex()
                    .gap_4()
                    .child(
                        card_box(t)
                            .flex_1()
                            .child(
                                div()
                                    .flex()
                                    .justify_between()
                                    .items_center()
                                    .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(self.tr("card_cpu_ram")))
                                    .child(self.badge("Live · 2s", t.live_emerald_bg, t.live_emerald)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap_4()
                                    .child(
                                        div()
                                            .flex_1()
                                            .p_3()
                                            .rounded(px(12.0))
                                            .bg(t.panel)
                                            .border_1()
                                            .border_color(t.border)
                                            .flex()
                                            .flex_col()
                                            .gap_2()
                                            .child(div().flex().justify_between().child(div().text_xs().text_color(t.muted).child("CPU")).child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(format!("{cpu_cur:.1}%"))))
                                            .child(charts::sparkline(cpu_vals, rgb(0x4285F4), 76.0))
                                            .child(div().text_xs().text_color(t.muted).child(format!("Avg {cpu_avg:.1}% · Peak {cpu_peak:.1}%"))),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .p_3()
                                            .rounded(px(12.0))
                                            .bg(t.panel)
                                            .border_1()
                                            .border_color(t.border)
                                            .flex()
                                            .flex_col()
                                            .gap_2()
                                            .child(div().flex().justify_between().child(div().text_xs().text_color(t.muted).child("RAM")).child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(format!("{ram_cur:.1}%"))))
                                            .child(charts::sparkline(ram_vals, rgb(0x9B72CB), 76.0))
                                            .child(div().text_xs().text_color(t.muted).child(format!("{ram_free:.1} / {ram_total:.1} GiB free"))),
                                    ),
                            ),
                    )
                    .child(
                        card_box(t)
                            .w(px(320.0))
                            .child(
                                div()
                                    .flex()
                                    .justify_between()
                                    .items_center()
                                    .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(self.tr("card_disk")))
                                    .child(div().text_xs().text_color(t.muted).child(self.cur_sys.get("ts").and_then(|v| v.as_str()).unwrap_or("").to_string())),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .gap_1()
                                    .children(disk_keys.iter().enumerate().map(|(i, dk)| {
                                        let active = i == sel_idx;
                                        div()
                                            .id(SharedString::from(format!("disk-{i}")))
                                            .px_2()
                                            .py_0p5()
                                            .rounded(px(7.0))
                                            .bg(if active { t.accent_blue_bg } else { t.panel })
                                            .text_xs()
                                            .text_color(if active { t.accent_blue } else { t.muted })
                                            .cursor_pointer()
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.selected_disk_idx = i;
                                                cx.notify();
                                            }))
                                            .child(dk.clone())
                                    })),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_4()
                                    .child(
                                        div()
                                            .relative()
                                            .w(px(110.0))
                                            .h(px(110.0))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .child(charts::disk_donut(disk_free_pct, t.muted_bg, 110.0))
                                            .child(
                                                div()
                                                    .absolute()
                                                    .flex()
                                                    .flex_col()
                                                    .items_center()
                                                    .child(div().text_base().font_weight(gpui::FontWeight::BOLD).child(format!("{disk_free_pct:.0}%")))
                                                    .child(div().text_xs().text_color(t.muted).child("free")),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .gap_1()
                                            .text_xs()
                                            .child(format!("Used: {disk_used:.1} GB"))
                                            .child(format!("Free: {disk_free:.1} GB"))
                                            .child(format!("Total: {disk_total:.1} GB")),
                                    ),
                            ),
                    ),
            )
            // Live Audit Stream
            .child(
                card_box(t)
                    .child(
                        div()
                            .flex()
                            .justify_between()
                            .items_center()
                            .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(self.tr("card_live_audit")))
                            .child(
                                self.render_button(self.tr("btn_clear"), t.panel, t.text_2, t.border_strong)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.audit_entries.clear();
                                        cx.notify();
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1p5()
                            .max_h(px(260.0))
                            .id("dash-audit-scroll")
                            .overflow_y_scroll()
                            .children(self.audit_entries.iter().take(40).map(|e| {
                                let tool = e.get("tool").and_then(|v| v.as_str()).unwrap_or("log").to_string();
                                let ts = e.get("timestamp").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                let det = e.get("detail").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                div()
                                    .px_3()
                                    .py_1p5()
                                    .rounded(px(9.0))
                                    .bg(t.panel)
                                    .flex()
                                    .items_center()
                                    .gap_3()
                                    .child(self.badge(tool, t.accent_indigo_bg, t.accent_indigo))
                                    .child(div().text_xs().text_color(t.muted).child(ts))
                                    .child(div().flex_1().text_xs().text_color(t.text_2).overflow_hidden().child(det))
                            })),
                    ),
            )
            .into_any_element()
    }

    pub fn render_approvals(&self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let pending: Vec<Value> = self
            .approvals
            .iter()
            .filter(|i| i.get("status").and_then(|v| v.as_str()) == Some("pending"))
            .cloned()
            .collect();
        let history: Vec<Value> = self
            .approvals
            .iter()
            .filter(|i| i.get("status").and_then(|v| v.as_str()) != Some("pending"))
            .take(30)
            .cloned()
            .collect();

        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                card_box(t)
                    .child(
                        div()
                            .flex()
                            .justify_between()
                            .items_center()
                            .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(format!("Pending Approvals ({})", pending.len())))
                            .child(self.render_button(self.tr("btn_refresh"), t.panel, t.text, t.border_strong).on_click(cx.listener(|this, _, _, cx| this.poll_live_tick(cx)))),
                    )
                    .when(pending.is_empty(), |d| {
                        d.child(div().text_xs().text_color(t.muted).child("No pending approval requests right now."))
                    })
                    .children(pending.into_iter().map(|item| {
                        let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let id_a = id.clone();
                        let id_d = id.clone();
                        let tool = item.get("tool").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let impact = item.get("impact").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let args_s = serde_json::to_string_pretty(item.get("args").unwrap_or(&json!({}))).unwrap_or_default();
                        let exp = item.get("expires_ts").and_then(|v| v.as_f64()).unwrap_or(0.0);
                        let rem = (exp - security::now_secs()).max(0.0) as u64;
                        div()
                            .p_3p5()
                            .rounded(px(14.0))
                            .bg(t.panel)
                            .border_1()
                            .border_color(t.warn)
                            .flex()
                            .flex_col()
                            .gap_2()
                            .child(
                                div()
                                    .flex()
                                    .justify_between()
                                    .items_center()
                                    .child(div().flex().items_center().gap_2().child(self.badge(tool, t.warn_bg, t.warn)).child(div().text_xs().text_color(t.muted).child(id)))
                                    .child(self.badge(format!("~{rem}s left"), t.danger_bg, t.danger)),
                            )
                            .child(div().text_xs().font_weight(gpui::FontWeight::SEMIBOLD).child(impact))
                            .child(div().p_2().rounded(px(8.0)).bg(t.term_bg).text_xs().text_color(t.term_fg).child(args_s))
                            .child(
                                div()
                                    .flex()
                                    .gap_2()
                                    .child(
                                        self.render_button("Approve", t.ok_bg, t.ok, t.ok)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                match security::decide_approval(&this.base_dir, &id_a, "approve") {
                                                    Ok(_) => this.notify_toast(format!("Approved {id_a}"), false, cx),
                                                    Err(e) => this.notify_toast(format!("{e}"), true, cx),
                                                }
                                                this.poll_live_tick(cx);
                                            })),
                                    )
                                    .child(
                                        self.render_button("Deny", t.danger_bg, t.danger, t.danger)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                match security::decide_approval(&this.base_dir, &id_d, "deny") {
                                                    Ok(_) => this.notify_toast(format!("Denied {id_d}"), false, cx),
                                                    Err(e) => this.notify_toast(format!("{e}"), true, cx),
                                                }
                                                this.poll_live_tick(cx);
                                            })),
                                    ),
                            )
                    })),
            )
            .child(
                card_box(t)
                    .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child("Recent Approval History"))
                    .children(history.into_iter().map(|item| {
                        let st = item.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let (bg, fg) = match st.as_str() {
                            "approved" | "used" => (t.ok_bg, t.ok),
                            "denied" => (t.danger_bg, t.danger),
                            _ => (t.warn_bg, t.warn),
                        };
                        div()
                            .px_3()
                            .py_1p5()
                            .rounded(px(9.0))
                            .bg(t.panel)
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(div().text_xs().text_color(t.muted).child(item.get("decided_at").and_then(|v| v.as_str()).unwrap_or("").to_string()))
                            .child(div().text_xs().font_weight(gpui::FontWeight::SEMIBOLD).child(item.get("tool").and_then(|v| v.as_str()).unwrap_or("").to_string()))
                            .child(self.badge(st, bg, fg))
                            .child(div().flex_1().text_xs().text_color(t.text_2).overflow_hidden().child(item.get("impact").and_then(|v| v.as_str()).unwrap_or("").to_string()))
                    })),
            )
            .into_any_element()
    }

    pub fn render_tools(&self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let subtabs = div()
            .flex()
            .gap_2()
            .child(subtab_pill("tools-bi", "Built-in Tools", self.tools_sub == ToolsSub::Builtin, t).on_click(cx.listener(|this, _, _, cx| { this.tools_sub = ToolsSub::Builtin; cx.notify(); })))
            .child(subtab_pill("tools-ext", "External MCP Hub", self.tools_sub == ToolsSub::McpExt, t).on_click(cx.listener(|this, _, _, cx| { this.tools_sub = ToolsSub::McpExt; cx.notify(); })));

        if self.tools_sub == ToolsSub::McpExt {
            return div()
                .flex()
                .flex_col()
                .gap_4()
                .child(subtabs)
                .child(
                    card_box(t)
                        .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(self.tr("ext_add_head")))
                        .child(
                            div()
                                .grid()
                                .grid_cols(3)
                                .gap_2()
                                .child(self.inp_ext_id.clone())
                                .child(self.inp_ext_name.clone())
                                .child(self.inp_ext_transport.clone()),
                        )
                        .child(
                            div()
                                .grid()
                                .grid_cols(3)
                                .gap_2()
                                .child(self.inp_ext_cmd.clone())
                                .child(self.inp_ext_args.clone())
                                .child(self.inp_ext_url.clone()),
                        )
                        .child(
                            div().child(
                                self.render_button(self.tr("ext_save_btn"), t.accent_blue, rgb(0xFFFFFF), t.accent_blue)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let entry = json!({
                                            "id": this.inp_ext_id.read(cx).value(),
                                            "name": this.inp_ext_name.read(cx).value(),
                                            "transport": this.inp_ext_transport.read(cx).value(),
                                            "command": this.inp_ext_cmd.read(cx).value(),
                                            "args": this.inp_ext_args.read(cx).value(),
                                            "url": this.inp_ext_url.read(cx).value(),
                                            "enabled": true,
                                        });
                                        match mcp_bridge::validate_server_entry(&entry) {
                                            Ok(clean) => {
                                                let sid = clean["id"].as_str().unwrap_or("").to_string();
                                                let mut list = mcp_bridge::load_servers(&this.base_dir);
                                                list.retain(|s| s.get("id").and_then(|v| v.as_str()) != Some(&sid));
                                                list.push(clean);
                                                let _ = mcp_bridge::save_servers(&this.base_dir, &list);
                                                this.ext_servers = list;
                                                this.notify_toast(format!("Saved external MCP server '{sid}'"), false, cx);
                                            }
                                            Err(e) => this.notify_toast(format!("{e}"), true, cx),
                                        }
                                    })),
                            ),
                        ),
                )
                .child(
                    card_box(t)
                        .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(self.tr("ext_list_head")))
                        .when(self.ext_servers.is_empty(), |d| d.child(div().text_xs().text_color(t.muted).child("No external MCP servers connected yet.")))
                        .children(self.ext_servers.iter().map(|s| {
                            let sid = s.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            let sid_t = sid.clone();
                            let sid_test = sid.clone();
                            let sid_del = sid.clone();
                            let enabled = s.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
                            let tr_s = s.get("transport").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            let target = if tr_s == "stdio" {
                                s.get("command").and_then(|v| v.as_str()).unwrap_or("").to_string()
                            } else {
                                s.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string()
                            };
                            div()
                                .p_3()
                                .rounded(px(11.0))
                                .bg(t.panel)
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .child(self.badge(if enabled { "ON" } else { "OFF" }, if enabled { t.ok_bg } else { t.muted_bg }, if enabled { t.ok } else { t.muted }))
                                        .child(div().text_xs().font_weight(gpui::FontWeight::BOLD).child(sid))
                                        .child(self.badge(tr_s, t.accent_indigo_bg, t.accent_indigo))
                                        .child(div().text_xs().text_color(t.muted).child(target)),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .gap_1p5()
                                        .child(self.render_button(if enabled { "Disable" } else { "Enable" }, t.card, t.text_2, t.border_strong).on_click(cx.listener(move |this, _, _, cx| {
                                            let mut list = mcp_bridge::load_servers(&this.base_dir);
                                            if let Some(x) = list.iter_mut().find(|v| v.get("id").and_then(|i| i.as_str()) == Some(&sid_t)) {
                                                let nxt = !x.get("enabled").and_then(|b| b.as_bool()).unwrap_or(false);
                                                x["enabled"] = json!(nxt);
                                                ToolRegistry::set_external_server_enabled(&sid_t, nxt);
                                            }
                                            let _ = mcp_bridge::save_servers(&this.base_dir, &list);
                                            this.ext_servers = list;
                                            cx.notify();
                                        })))
                                        .child(self.render_button("Test", t.accent_blue_bg, t.accent_blue, t.accent_blue).on_click(cx.listener(move |this, _, _, cx| {
                                            let list = mcp_bridge::load_servers(&this.base_dir);
                                            if let Some(srv) = list.into_iter().find(|v| v.get("id").and_then(|i| i.as_str()) == Some(&sid_test)) {
                                                this.mcp_test_output = "Testing connection...".to_string();
                                                cx.notify();
                                                cx.spawn(async move |entity, cx| {
                                                    let res = cx.background_executor().spawn(async move {
                                                        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                                                        rt.block_on(mcp_bridge::test_server_connection(&srv, Duration::from_secs(15)))
                                                    }).await;
                                                    let _ = entity.update(cx, |app, cx| {
                                                        app.mcp_test_output = serde_json::to_string_pretty(&res).unwrap_or_default();
                                                        cx.notify();
                                                    });
                                                }).detach();
                                            }
                                        })))
                                        .child(self.render_button("Delete", t.danger_bg, t.danger, t.danger).on_click(cx.listener(move |this, _, _, cx| {
                                            let mut list = mcp_bridge::load_servers(&this.base_dir);
                                            list.retain(|v| v.get("id").and_then(|i| i.as_str()) != Some(&sid_del));
                                            let _ = mcp_bridge::save_servers(&this.base_dir, &list);
                                            ToolRegistry::unregister_external_server(&sid_del);
                                            this.ext_servers = list;
                                            cx.notify();
                                        }))),
                                )
                        }))
                        .when(!self.mcp_test_output.is_empty(), |d| {
                            d.child(div().p_3().rounded(px(10.0)).bg(t.term_bg).text_xs().text_color(t.term_fg).child(self.mcp_test_output.clone()))
                        }),
                )
                .into_any_element();
        }

        // Built-in Tools view
        let query = self.inp_tools_search.read(cx).value().to_ascii_lowercase();
        let def_pol = config::get_str(&self.cfg, "security.default_policy", "deny");
        let all_tools = ToolRegistry::list_all();
        let mut cats = vec!["All".to_string()];
        for s in &all_tools {
            if !cats.contains(&s.category) {
                cats.push(s.category.clone());
            }
        }
        let filtered: Vec<_> = all_tools
            .into_iter()
            .filter(|s| self.selected_tool_cat == "All" || s.category == self.selected_tool_cat)
            .filter(|s| {
                query.is_empty()
                    || s.name.to_ascii_lowercase().contains(&query)
                    || s.category.to_ascii_lowercase().contains(&query)
            })
            .collect();

        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(subtabs)
            .child(
                card_box(t)
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .justify_between()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(div().text_xs().font_weight(gpui::FontWeight::SEMIBOLD).child("Default Policy:"))
                                    .children(["allow", "ask", "deny"].iter().map(|pol| {
                                        let p = *pol;
                                        let active = def_pol == p;
                                        self.render_button(
                                            p,
                                            if active { t.accent_blue } else { t.panel },
                                            if active { rgb(0xFFFFFF) } else { t.text_2 },
                                            if active { t.accent_blue } else { t.border_strong },
                                        )
                                        .on_click(cx.listener(move |this, _, _, cx| this.set_default_policy(p, cx)))
                                    })),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap_1p5()
                                    .child(self.render_button("All Ask", t.warn_bg, t.warn, t.warn).on_click(cx.listener(|this, _, _, cx| this.apply_tool_preset("all_ask", cx))))
                                    .child(self.render_button("Read-Only", t.ok_bg, t.ok, t.ok).on_click(cx.listener(|this, _, _, cx| this.apply_tool_preset("read_only", cx))))
                                    .child(self.render_button("All Allow", t.accent_blue_bg, t.accent_blue, t.accent_blue).on_click(cx.listener(|this, _, _, cx| this.apply_tool_preset("all_allow", cx))))
                                    .child(self.render_button("Reset", t.panel, t.text_2, t.border_strong).on_click(cx.listener(|this, _, _, cx| this.apply_tool_preset("reset", cx)))),
                            ),
                    )
                    .child(div().flex().flex_wrap().gap_1p5().children(cats.into_iter().map(|c| {
                        let active = self.selected_tool_cat == c;
                        let cc = c.clone();
                        div()
                            .id(SharedString::from(format!("tcat-{c}")))
                            .px_2p5()
                            .py_1()
                            .rounded(px(999.0))
                            .bg(if active { t.accent_indigo_bg } else { t.panel })
                            .text_xs()
                            .text_color(if active { t.accent_indigo } else { t.muted })
                            .cursor_pointer()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.selected_tool_cat = cc.clone();
                                cx.notify();
                            }))
                            .child(c)
                    })))
                    .child(self.inp_tools_search.clone())
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1p5()
                            .children(filtered.into_iter().map(|spec| {
                                let eff = security::effective_policy(&spec.name, &self.cfg);
                                let (avail, _) = capabilities::is_tool_available(&spec.name, &self.caps);
                                let tname = spec.name.clone();
                                div()
                                    .px_3()
                                    .py_2()
                                    .rounded(px(10.0))
                                    .bg(t.panel)
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap_3()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_2()
                                            .child(div().text_xs().font_weight(gpui::FontWeight::BOLD).child(spec.name.clone()))
                                            .child(self.badge(spec.category, t.muted_bg, t.muted))
                                            .child(self.badge(
                                                if spec.read_only_hint { "Read-only" } else { "Mutating" },
                                                if spec.read_only_hint { t.ok_bg } else { t.warn_bg },
                                                if spec.read_only_hint { t.ok } else { t.warn },
                                            ))
                                            .when(!avail, |d| d.child(self.badge("Unavailable", t.danger_bg, t.danger))),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .gap_1()
                                            .children(["allow", "ask", "deny"].iter().map(|p| {
                                                let pol = *p;
                                                let active = eff == pol;
                                                let tn = tname.clone();
                                                let (abg, afg) = match pol {
                                                    "allow" => (t.ok_bg, t.ok),
                                                    "ask" => (t.warn_bg, t.warn),
                                                    _ => (t.danger_bg, t.danger),
                                                };
                                                div()
                                                    .id(SharedString::from(format!("pol-{tn}-{pol}")))
                                                    .px_2p5()
                                                    .py_1()
                                                    .rounded(px(7.0))
                                                    .bg(if active { abg } else { t.card })
                                                    .border_1()
                                                    .border_color(if active { afg } else { t.border })
                                                    .text_xs()
                                                    .font_weight(if active { gpui::FontWeight::BOLD } else { gpui::FontWeight::NORMAL })
                                                    .text_color(if active { afg } else { t.muted })
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.set_tool_policy(&tn, pol, cx);
                                                    }))
                                                    .child(pol)
                                            })),
                                    )
                            })),
                    ),
            )
            .into_any_element()
    }

    pub fn render_security(&self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let subtabs = div()
            .flex()
            .gap_2()
            .child(subtab_pill("sec-prof", "Profiles & Scope", self.sec_sub == SecuritySub::Profiles, t).on_click(cx.listener(|this, _, _, cx| { this.sec_sub = SecuritySub::Profiles; cx.notify(); })))
            .child(subtab_pill("sec-grd", "Guardrails & 2FA", self.sec_sub == SecuritySub::Guardrails, t).on_click(cx.listener(|this, _, _, cx| { this.sec_sub = SecuritySub::Guardrails; cx.notify(); })))
            .child(subtab_pill("sec-oa", "OAuth 2.1", self.sec_sub == SecuritySub::OAuth, t).on_click(cx.listener(|this, _, _, cx| {
                this.sec_sub = SecuritySub::OAuth;
                this.oauth_summary = oauth::list_grants_summary(&this.base_dir);
                cx.notify();
            })))
            .child(subtab_pill("sec-undo", "Undo Stack", self.sec_sub == SecuritySub::Undo, t).on_click(cx.listener(|this, _, _, cx| {
                this.sec_sub = SecuritySub::Undo;
                this.undo_items = security::list_undo(&this.base_dir);
                cx.notify();
            })));

        let inner: AnyElement = match self.sec_sub {
            SecuritySub::Profiles => {
                let active_id = self.profiles_data.get("active_profile").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let profs = self.profiles_data.get("profiles").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                let smode = config::get_str(&self.cfg, "security.access_scope.mode", "project");
                let restrict = config::get_bool(&self.cfg, "security.access_scope.restrict_global_gui", true);
                div()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .child(
                        card_box(t)
                            .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(self.tr("prof_head")))
                            .child(
                                div()
                                    .grid()
                                    .grid_cols(3)
                                    .gap_3()
                                    .children(profs.into_iter().map(|p| {
                                        let pid = p.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                        let pid_a = pid.clone();
                                        let pid_d = pid.clone();
                                        let is_act = pid == active_id;
                                        let builtin = p.get("builtin").and_then(|v| v.as_bool()).unwrap_or(false);
                                        div()
                                            .p_3()
                                            .rounded(px(12.0))
                                            .bg(t.panel)
                                            .border_1()
                                            .border_color(if is_act { t.accent_blue } else { t.border })
                                            .flex()
                                            .flex_col()
                                            .gap_2()
                                            .child(div().flex().justify_between().items_center().child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(p.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string())).when(is_act, |d| d.child(self.badge("ACTIVE", t.accent_blue_bg, t.accent_blue))))
                                            .child(div().text_xs().text_color(t.muted).child(p.get("description").and_then(|v| v.as_str()).unwrap_or("").to_string()))
                                            .child(
                                                div()
                                                    .flex()
                                                    .gap_1p5()
                                                    .child(self.render_button(self.tr("prof_apply_btn"), t.accent_blue, rgb(0xFFFFFF), t.accent_blue).on_click(cx.listener(move |this, _, _, cx| {
                                                        match profiles::apply_profile(&this.base_dir, &pid_a) {
                                                            Ok(_) => {
                                                                this.refresh_all(cx);
                                                                this.notify_toast(format!("Applied profile '{pid_a}'"), false, cx);
                                                            }
                                                            Err(e) => this.notify_toast(format!("{e}"), true, cx),
                                                        }
                                                    })))
                                                    .when(!builtin, |d| {
                                                        d.child(self.render_button("Delete", t.danger_bg, t.danger, t.danger).on_click(cx.listener(move |this, _, _, cx| {
                                                            let _ = profiles::delete_custom_profile(&this.base_dir, &pid_d);
                                                            this.profiles_data = profiles::list_profiles(&this.base_dir);
                                                            cx.notify();
                                                        })))
                                                    }),
                                            )
                                    })),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap_2()
                                    .child(self.inp_prof_name.clone())
                                    .child(self.inp_prof_desc.clone())
                                    .child(self.render_button(self.tr("prof_save_btn"), t.card, t.text, t.border_strong).on_click(cx.listener(|this, _, _, cx| {
                                        match profiles::save_custom_profile(&this.base_dir, &this.inp_prof_name.read(cx).value(), &this.inp_prof_desc.read(cx).value()) {
                                            Ok(_) => {
                                                this.profiles_data = profiles::list_profiles(&this.base_dir);
                                                this.notify_toast("Saved custom profile", false, cx);
                                            }
                                            Err(e) => this.notify_toast(format!("{e}"), true, cx),
                                        }
                                    }))),
                            ),
                    )
                    .child(
                        card_box(t)
                            .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(self.tr("scope_head")))
                            .child(
                                div()
                                    .flex()
                                    .gap_2()
                                    .children(["full", "project", "app", "combined"].iter().map(|m| {
                                        let mode = *m;
                                        let act = smode == mode;
                                        self.render_button(mode, if act { t.accent_blue } else { t.panel }, if act { rgb(0xFFFFFF) } else { t.text_2 }, if act { t.accent_blue } else { t.border_strong })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if let Ok(nc) = config::patch_to(&this.base_dir, &json!({"security": {"access_scope": {"mode": mode}}})) {
                                                    this.cfg = nc;
                                                    this.notify_toast(format!("Scope mode -> {mode}"), false, cx);
                                                }
                                            }))
                                    }))
                                    .child(
                                        self.render_button(
                                            format!("Restrict Global GUI: {}", if restrict { "ON" } else { "OFF" }),
                                            if restrict { t.ok_bg } else { t.panel },
                                            if restrict { t.ok } else { t.text_2 },
                                            t.border_strong,
                                        )
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Ok(nc) = config::patch_to(&this.base_dir, &json!({"security": {"access_scope": {"restrict_global_gui": !restrict}}})) {
                                                this.cfg = nc;
                                                cx.notify();
                                            }
                                        })),
                                    ),
                            )
                            .child(div().text_xs().text_color(t.muted).child("Allowed Projects (one folder per line)"))
                            .child(self.inp_scope_projects.clone())
                            .child(div().text_xs().text_color(t.muted).child("Allowed Apps (one name per line)"))
                            .child(self.inp_scope_apps.clone())
                            .child(
                                div()
                                    .flex()
                                    .gap_2()
                                    .child(self.render_button(self.tr("scope_save_btn"), t.accent_blue, rgb(0xFFFFFF), t.accent_blue).on_click(cx.listener(|this, _, _, cx| {
                                        let projects = parse_lines(this.inp_scope_projects.read(cx).value());
                                        let apps = parse_lines(this.inp_scope_apps.read(cx).value());
                                        match config::patch_to(&this.base_dir, &json!({"security": {"access_scope": {"allowed_projects": projects, "allowed_apps": apps}}})) {
                                            Ok(nc) => {
                                                this.cfg = nc;
                                                this.notify_toast("Access scope saved", false, cx);
                                            }
                                            Err(e) => this.notify_toast(format!("{e}"), true, cx),
                                        }
                                    })))
                                    .child(self.render_button("Detect Open Apps", t.panel, t.text, t.border_strong).on_click(cx.listener(|this, _, _, cx| {
                                        this.open_apps = platform::open_apps_summary(20);
                                        cx.notify();
                                    }))),
                            )
                            .when(!self.open_apps.is_empty(), |d| {
                                d.child(div().flex().flex_wrap().gap_1p5().children(self.open_apps.iter().map(|a| {
                                    let app_name = a.clone();
                                    self.render_button(format!("+ {a}"), t.muted_bg, t.text_2, t.border)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            let cur = this.inp_scope_apps.read(cx).value();
                                            let next = if cur.trim().is_empty() { app_name.clone() } else { format!("{cur}\n{app_name}") };
                                            this.inp_scope_apps.update(cx, |i, icx| i.set_value(next, icx));
                                        }))
                                })))
                            }),
                    )
                    .into_any_element()
            }
            SecuritySub::Guardrails => {
                let req_apr = config::get_bool(&self.cfg, "security.require_approval", true);
                let undo_en = config::get_bool(&self.cfg, "security.undo_enabled", true);
                div()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .child(
                        card_box(t)
                            .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child("Path & Command Guardrails + Rate Limits"))
                            .child(div().text_xs().text_color(t.muted).child("Path Allowlist"))
                            .child(self.inp_sec_allow.clone())
                            .child(div().text_xs().text_color(t.muted).child("Path Denylist"))
                            .child(self.inp_sec_deny.clone())
                            .child(div().text_xs().text_color(t.muted).child("Command Denylist Regexes"))
                            .child(self.inp_sec_cmd_deny.clone())
                            .child(
                                div()
                                    .grid()
                                    .grid_cols(5)
                                    .gap_2()
                                    .child(self.inp_rl_min.clone())
                                    .child(self.inp_rl_hour.clone())
                                    .child(self.inp_rl_day.clone())
                                    .child(self.inp_apr_timeout.clone())
                                    .child(self.inp_undo_max.clone()),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap_2()
                                    .child(self.render_button(format!("Require Approval: {}", if req_apr { "ON" } else { "OFF" }), if req_apr { t.ok_bg } else { t.panel }, if req_apr { t.ok } else { t.text_2 }, t.border_strong).on_click(cx.listener(move |this, _, _, cx| {
                                        if let Ok(nc) = config::patch_to(&this.base_dir, &json!({"security": {"require_approval": !req_apr}})) { this.cfg = nc; cx.notify(); }
                                    })))
                                    .child(self.render_button(format!("Undo Snapshots: {}", if undo_en { "ON" } else { "OFF" }), if undo_en { t.ok_bg } else { t.panel }, if undo_en { t.ok } else { t.text_2 }, t.border_strong).on_click(cx.listener(move |this, _, _, cx| {
                                        if let Ok(nc) = config::patch_to(&this.base_dir, &json!({"security": {"undo_enabled": !undo_en}})) { this.cfg = nc; cx.notify(); }
                                    })))
                                    .child(self.render_button(self.tr("sec_save_btn"), t.accent_blue, rgb(0xFFFFFF), t.accent_blue).on_click(cx.listener(|this, _, _, cx| {
                                        let patch = json!({
                                            "security": {
                                                "path_allowlist": parse_lines(this.inp_sec_allow.read(cx).value()),
                                                "path_denylist": parse_lines(this.inp_sec_deny.read(cx).value()),
                                                "command_denylist_regex": parse_lines(this.inp_sec_cmd_deny.read(cx).value()),
                                                "rate_limit": {
                                                    "per_minute": this.inp_rl_min.read(cx).value().parse::<i64>().unwrap_or(60),
                                                    "per_hour": this.inp_rl_hour.read(cx).value().parse::<i64>().unwrap_or(300),
                                                    "per_day": this.inp_rl_day.read(cx).value().parse::<i64>().unwrap_or(2000),
                                                },
                                                "approval_timeout_seconds": this.inp_apr_timeout.read(cx).value().parse::<i64>().unwrap_or(8),
                                                "undo_max_snapshots": this.inp_undo_max.read(cx).value().parse::<i64>().unwrap_or(20),
                                            }
                                        });
                                        match config::patch_to(&this.base_dir, &patch) {
                                            Ok(nc) => {
                                                this.cfg = nc;
                                                this.notify_toast("Guardrails saved", false, cx);
                                            }
                                            Err(e) => this.notify_toast(format!("{e}"), true, cx),
                                        }
                                    }))),
                            ),
                    )
                    .child(
                        card_box(t)
                            .child(div().flex().justify_between().items_center().child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child("Dashboard TOTP 2FA")).child(self.badge(if self.totp_required { "ENABLED" } else { "DISABLED" }, if self.totp_required { t.ok_bg } else { t.muted_bg }, if self.totp_required { t.ok } else { t.muted })))
                            .child(
                                div()
                                    .flex()
                                    .gap_2()
                                    .child(self.render_button("Setup TOTP", t.accent_indigo_bg, t.accent_indigo, t.accent_indigo).on_click(cx.listener(|this, _, _, cx| {
                                        let sec = security::totp_generate_secret();
                                        let uri = security::totp_uri(&sec, "admin", "GeminiPCAgent");
                                        this.totp_pending_secret = Some(sec);
                                        this.totp_pending_uri = Some(uri);
                                        cx.notify();
                                    })))
                                    .child(self.render_button("Disable TOTP", t.danger_bg, t.danger, t.danger).on_click(cx.listener(|this, _, _, cx| {
                                        let _ = security::clear_totp_secret(&this.base_dir);
                                        let _ = config::set_value_in(&this.base_dir, "admin.totp", json!(false));
                                        watchdog::invalidate_integrity_key(&this.base_dir);
                                        this.totp_required = false;
                                        this.totp_pending_secret = None;
                                        this.totp_pending_uri = None;
                                        this.notify_toast("TOTP 2FA disabled", false, cx);
                                    }))),
                            )
                            .when_some(self.totp_pending_secret.clone(), |d, sec| {
                                let uri = self.totp_pending_uri.clone().unwrap_or_default();
                                d.child(div().p_3().rounded(px(10.0)).bg(t.term_bg).text_xs().text_color(t.term_fg).child(format!("Secret: {sec}\nURI: {uri}")))
                                    .child(
                                        div()
                                            .flex()
                                            .gap_2()
                                            .child(self.inp_totp_verify.clone())
                                            .child(self.render_button("Verify & Enable", t.ok_bg, t.ok, t.ok).on_click(cx.listener(move |this, _, _, cx| {
                                                let code = this.inp_totp_verify.read(cx).value();
                                                if security::totp_verify(&sec, &code, 1) {
                                                    let _ = security::save_totp_secret(&this.base_dir, &sec);
                                                    let _ = config::set_value_in(&this.base_dir, "admin.totp", json!(true));
                                                    watchdog::rotate_integrity_key(&this.base_dir);
                                                    this.totp_required = true;
                                                    this.totp_pending_secret = None;
                                                    this.notify_toast("TOTP 2FA enabled!", false, cx);
                                                } else {
                                                    this.notify_toast("Invalid 6-digit TOTP code", true, cx);
                                                }
                                            }))),
                                    )
                            }),
                    )
                    .into_any_element()
            }
            SecuritySub::OAuth => {
                let grants = self.oauth_summary.get("grants").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                let clients = self.oauth_summary.get("clients").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                let custom_pw = self.oauth_summary.get("custom_password_set").and_then(|v| v.as_bool()).unwrap_or(false);
                div()
                    .flex()
                    .flex_col()
                    .gap_4()
                    .child(
                        card_box(t)
                            .child(div().flex().justify_between().child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child("OAuth 2.1 + PKCE S256 Management")).child(self.badge(format!("mode: {}", config::get_str(&self.cfg, "auth.mode", "oauth")), t.accent_blue_bg, t.accent_blue)))
                            .child(div().text_xs().text_color(t.muted).child(if custom_pw { "Custom PBKDF2-HMAC-SHA256 OAuth password is set." } else { "Using admin-token.txt fallback for OAuth consent." }))
                            .child(
                                div()
                                    .flex()
                                    .gap_2()
                                    .child(self.inp_oauth_pw.clone())
                                    .child(self.render_button("Set Password", t.accent_blue, rgb(0xFFFFFF), t.accent_blue).on_click(cx.listener(|this, _, _, cx| {
                                        let pw = this.inp_oauth_pw.read(cx).value();
                                        match oauth::set_password(&this.base_dir, &pw) {
                                            Ok(()) => {
                                                this.inp_oauth_pw.update(cx, |i, icx| i.set_value("", icx));
                                                this.oauth_summary = oauth::list_grants_summary(&this.base_dir);
                                                this.notify_toast("OAuth password updated", false, cx);
                                            }
                                            Err(e) => this.notify_toast(format!("{e}"), true, cx),
                                        }
                                    })))
                                    .child(self.render_button("Clear Password", t.panel, t.text_2, t.border_strong).on_click(cx.listener(|this, _, _, cx| {
                                        oauth::clear_password(&this.base_dir);
                                        this.oauth_summary = oauth::list_grants_summary(&this.base_dir);
                                        this.notify_toast("Reverted to admin-token fallback", false, cx);
                                    })))
                                    .child(self.render_button("Revoke All + Clear Clients", t.danger_bg, t.danger, t.danger).on_click(cx.listener(|this, _, _, cx| {
                                        let n = oauth::revoke_all_grants(&this.base_dir, true, "admin_revoke_all");
                                        this.oauth_summary = oauth::list_grants_summary(&this.base_dir);
                                        this.notify_toast(format!("Revoked {n} grant(s)"), false, cx);
                                    }))),
                            ),
                    )
                    .child(
                        card_box(t)
                            .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(format!("Grants ({}) · Clients ({})", grants.len(), clients.len())))
                            .children(grants.into_iter().map(|g| {
                                let gid = g.get("grant_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                let gid_r = gid.clone();
                                let rev = g.get("revoked").and_then(|v| v.as_bool()).unwrap_or(false);
                                div()
                                    .px_3()
                                    .py_2()
                                    .rounded(px(9.0))
                                    .bg(t.panel)
                                    .flex()
                                    .justify_between()
                                    .items_center()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_2()
                                            .child(self.badge(if rev { "REVOKED" } else { "ACTIVE" }, if rev { t.danger_bg } else { t.ok_bg }, if rev { t.danger } else { t.ok }))
                                            .child(div().text_xs().font_weight(gpui::FontWeight::BOLD).child(gid))
                                            .child(div().text_xs().text_color(t.muted).child(g.get("client_name").and_then(|v| v.as_str()).unwrap_or("").to_string())),
                                    )
                                    .when(!rev, |d| {
                                        d.child(self.render_button("Revoke", t.danger_bg, t.danger, t.danger).on_click(cx.listener(move |this, _, _, cx| {
                                            oauth::revoke_grant(&this.base_dir, &gid_r, "admin_revoked");
                                            this.oauth_summary = oauth::list_grants_summary(&this.base_dir);
                                            cx.notify();
                                        })))
                                    })
                            })),
                    )
                    .into_any_element()
            }
            SecuritySub::Undo => div()
                .flex()
                .flex_col()
                .gap_4()
                .child(
                    card_box(t)
                        .child(div().flex().justify_between().child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(format!("Undo Snapshots ({})", self.undo_items.len()))).child(self.render_button(self.tr("btn_refresh"), t.panel, t.text, t.border_strong).on_click(cx.listener(|this, _, _, cx| { this.undo_items = security::list_undo(&this.base_dir); cx.notify(); }))))
                        .when(self.undo_items.is_empty(), |d| d.child(div().text_xs().text_color(t.muted).child("No undo snapshots yet.")))
                        .children(self.undo_items.iter().map(|u| {
                            let id = u.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            let id_df = id.clone();
                            let id_rs = id.clone();
                            let restored = u.get("restored").and_then(|v| v.as_bool()).unwrap_or(false);
                            div()
                                .px_3()
                                .py_2()
                                .rounded(px(9.0))
                                .bg(t.panel)
                                .flex()
                                .justify_between()
                                .items_center()
                                .gap_2()
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_2()
                                        .child(self.badge(u.get("action").and_then(|v| v.as_str()).unwrap_or("").to_string(), t.accent_indigo_bg, t.accent_indigo))
                                        .child(div().text_xs().text_color(t.muted).child(u.get("timestamp").and_then(|v| v.as_str()).unwrap_or("").to_string()))
                                        .child(div().text_xs().child(u.get("original_path").and_then(|v| v.as_str()).unwrap_or("").to_string())),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .gap_1p5()
                                        .child(self.render_button("Diff", t.card, t.text_2, t.border_strong).on_click(cx.listener(move |this, _, _, cx| {
                                            match security::undo_diff(&this.base_dir, &id_df) {
                                                Ok(v) => this.undo_diff_text = v.get("diff").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                                                Err(e) => this.undo_diff_text = format!("Error: {e}"),
                                            }
                                            cx.notify();
                                        })))
                                        .child(self.render_button(if restored { "Restored" } else { "Restore" }, if restored { t.muted_bg } else { t.ok_bg }, if restored { t.muted } else { t.ok }, t.border_strong).on_click(cx.listener(move |this, _, _, cx| {
                                            match security::restore_undo(&this.base_dir, &id_rs) {
                                                Ok(m) => {
                                                    this.undo_items = security::list_undo(&this.base_dir);
                                                    this.notify_toast(m, false, cx);
                                                }
                                                Err(e) => this.notify_toast(format!("{e}"), true, cx),
                                            }
                                        }))),
                                )
                        }))
                        .when(!self.undo_diff_text.is_empty(), |d| {
                            d.child(div().p_3().rounded(px(10.0)).bg(t.term_bg).text_xs().text_color(t.term_fg).child(self.undo_diff_text.clone()))
                        }),
                )
                .into_any_element(),
        };

        div().flex().flex_col().gap_4().child(subtabs).child(inner).into_any_element()
    }

    pub fn render_workspace(&self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let subtabs = div()
            .flex()
            .gap_2()
            .child(subtab_pill("ws-prm", "Prompts & Brain", self.ws_sub == WorkspaceSub::Prompts, t).on_click(cx.listener(|this, _, _, cx| { this.ws_sub = WorkspaceSub::Prompts; cx.notify(); })))
            .child(subtab_pill("ws-tsk", "Tasks & Templates", self.ws_sub == WorkspaceSub::Tasks, t).on_click(cx.listener(|this, _, _, cx| { this.ws_sub = WorkspaceSub::Tasks; cx.notify(); })))
            .child(subtab_pill("ws-gal", "Gallery & Jobs", self.ws_sub == WorkspaceSub::Gallery, t).on_click(cx.listener(|this, _, _, cx| {
                this.ws_sub = WorkspaceSub::Gallery;
                this.refresh_shots();
                this.jobs_list = supervisor::get_supervisor(&this.base_dir).list_jobs(50);
                this.refresh_recent_cmds();
                cx.notify();
            })));

        let inner: AnyElement = match self.ws_sub {
            WorkspaceSub::Prompts => div()
                .flex()
                .flex_col()
                .gap_4()
                .child(
                    card_box(t)
                        .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child("Prompt Library"))
                        .child(div().grid().grid_cols(2).gap_2().child(self.inp_prm_title.clone()).child(self.inp_prm_tags.clone()))
                        .child(self.inp_prm_text.clone())
                        .child(div().child(self.render_button("Save Prompt", t.accent_blue, rgb(0xFFFFFF), t.accent_blue).on_click(cx.listener(|this, _, _, cx| {
                            let title = this.inp_prm_title.read(cx).value();
                            let text = this.inp_prm_text.read(cx).value();
                            let tags: Vec<Value> = this.inp_prm_tags.read(cx).value().split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).map(|s| json!(s)).collect();
                            if title.trim().is_empty() || text.trim().is_empty() {
                                this.notify_toast("Title and text required", true, cx);
                                return;
                            }
                            let rb: [u8; 3] = rand::random();
                            let mut all = gpa_core::tools::context::load_prompts(&this.base_dir);
                            all.push(json!({"id": format!("prm_{}", hex::encode(rb)), "title": title, "text": text, "tags": tags, "created_at": security::iso_now()}));
                            let _ = security::write_json_atomic(&gpa_core::tools::context::prompts_file(&this.base_dir), &Value::Array(all.clone()));
                            this.prompts_list = all;
                            this.inp_prm_title.update(cx, |i, icx| i.set_value("", icx));
                            this.inp_prm_text.update(cx, |i, icx| i.set_value("", icx));
                            this.notify_toast("Prompt saved", false, cx);
                        }))))
                        .children(self.prompts_list.iter().rev().map(|p| {
                            let id = p.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            let text = p.get("text").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            div()
                                .p_3()
                                .rounded(px(10.0))
                                .bg(t.panel)
                                .flex()
                                .justify_between()
                                .items_center()
                                .gap_2()
                                .child(div().flex().flex_col().gap_0p5().child(div().text_xs().font_weight(gpui::FontWeight::BOLD).child(p.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string())).child(div().text_xs().text_color(t.muted).child(text.chars().take(120).collect::<String>())))
                                .child(
                                    div()
                                        .flex()
                                        .gap_1p5()
                                        .child(self.render_button("Copy", t.card, t.text_2, t.border_strong).on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(text.clone()));
                                            this.notify_toast("Copied prompt to clipboard", false, cx);
                                        })))
                                        .child(self.render_button("Delete", t.danger_bg, t.danger, t.danger).on_click(cx.listener(move |this, _, _, cx| {
                                            let mut all = gpa_core::tools::context::load_prompts(&this.base_dir);
                                            all.retain(|x| x.get("id").and_then(|v| v.as_str()) != Some(&id));
                                            let _ = security::write_json_atomic(&gpa_core::tools::context::prompts_file(&this.base_dir), &Value::Array(all.clone()));
                                            this.prompts_list = all;
                                            cx.notify();
                                        }))),
                                )
                        })),
                )
                .child(
                    card_box(t)
                        .child(div().flex().justify_between().child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child("Persistent Memory (memory.md)")).child(
                            div()
                                .flex()
                                .gap_1p5()
                                .child(self.render_button("Save Memory", t.accent_blue, rgb(0xFFFFFF), t.accent_blue).on_click(cx.listener(|this, _, _, cx| {
                                    let name = config::get_str(&this.cfg, "features.memory_file", "memory.md");
                                    let txt = this.inp_memory.read(cx).value();
                                    let _ = file_io::atomic_write_text(&this.base_dir.join(name), &txt, "utf-8", false, true, Some("\n"), None);
                                    this.notify_toast("Memory saved", false, cx);
                                })))
                                .child(self.render_button("Export Obsidian MD", t.accent_purple_bg, t.accent_purple, t.accent_purple).on_click(cx.listener(|this, _, _, cx| {
                                    let exp = this.base_dir.join("exports");
                                    let _ = fs::create_dir_all(&exp);
                                    let p = exp.join(format!("{}_Gemini_Session.md", jiff::Zoned::now().strftime("%Y%m%d_%H%M%S")));
                                    let mut md = format!("# Gemini PC Agent Export\n\n{}\n", this.inp_memory.read(cx).value());
                                    for e in this.audit_entries.iter().take(50) {
                                        md.push_str(&format!("- `{}` **{}** {}\n", e["timestamp"].as_str().unwrap_or(""), e["tool"].as_str().unwrap_or(""), e["detail"].as_str().unwrap_or("")));
                                    }
                                    let _ = fs::write(&p, md);
                                    this.notify_toast(format!("Exported {}", p.display()), false, cx);
                                }))),
                        ))
                        .child(self.inp_memory.clone()),
                )
                .child(
                    card_box(t)
                        .child(
                            div()
                                .flex()
                                .justify_between()
                                .items_center()
                                .child(div().flex().items_center().gap_2().child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child("Agentic Brain (AGENT_RULES.md)")).child(self.badge(self.agent_rules_persona.clone(), t.accent_indigo_bg, t.accent_indigo)))
                                .child(
                                    div()
                                        .flex()
                                        .gap_1p5()
                                        .children(["coding", "assistant", "obsidian", "custom"].iter().map(|p| {
                                            let preset = *p;
                                            self.render_button(preset, t.panel, t.text_2, t.border_strong)
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if let Ok(res) = agent_brain::apply_persona_preset(&this.base_dir, preset) {
                                                        let txt = res.get("content").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                                        this.agent_rules_persona = preset.to_string();
                                                        this.inp_rules.update(cx, |i, icx| i.set_value(txt, icx));
                                                        this.notify_toast(format!("Applied persona '{preset}'"), false, cx);
                                                    }
                                                }))
                                        }))
                                        .child(self.render_button("Save Rules", t.accent_blue, rgb(0xFFFFFF), t.accent_blue).on_click(cx.listener(|this, _, _, cx| {
                                            let txt = this.inp_rules.read(cx).value();
                                            let _ = agent_brain::save_rules(&this.base_dir, &txt, None);
                                            this.notify_toast("Saved AGENT_RULES.md", false, cx);
                                        }))),
                                ),
                        )
                        .child(self.inp_rules.clone()),
                )
                .into_any_element(),
            WorkspaceSub::Tasks => div()
                .flex()
                .flex_col()
                .gap_4()
                .child(
                    card_box(t)
                        .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child("Scheduled Tasks (HMAC-signed)"))
                        .child(div().grid().grid_cols(3).gap_2().child(self.inp_task_name.clone()).child(self.inp_task_cmd.clone()).child(self.inp_task_val.clone()))
                        .child(div().child(self.render_button("Add Interval Task", t.accent_blue, rgb(0xFFFFFF), t.accent_blue).on_click(cx.listener(|this, _, _, cx| {
                            let name = this.inp_task_name.read(cx).value();
                            let cmd = this.inp_task_cmd.read(cx).value();
                            let iv: i64 = this.inp_task_val.read(cx).value().parse().unwrap_or(60).max(1);
                            if name.trim().is_empty() || cmd.trim().is_empty() { return; }
                            let rb: [u8; 3] = rand::random();
                            let mut task = json!({"id": format!("tsk_{}", hex::encode(rb)), "name": name, "command": cmd, "cwd": "", "schedule_type": "interval", "interval_minutes": iv, "daily_time": "09:00", "enabled": true, "last_run_ts": 0});
                            task["hmac"] = json!(watchdog::compute_task_hmac(&this.base_dir, &task));
                            let tp = watchdog::tasks_file(&this.base_dir);
                            let mut list = security::read_json_retry(&tp, json!([])).as_array().cloned().unwrap_or_default();
                            list.push(task);
                            let _ = security::write_json_atomic(&tp, &Value::Array(list.clone()));
                            this.tasks_list = list;
                            this.notify_toast("Scheduled task added", false, cx);
                        }))))
                        .children(self.tasks_list.iter().map(|tsk| {
                            let tid = tsk.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            let tid_d = tid.clone();
                            let t_clone = tsk.clone();
                            div()
                                .px_3().py_2().rounded(px(9.0)).bg(t.panel).flex().justify_between().items_center()
                                .child(div().flex().items_center().gap_2().child(div().text_xs().font_weight(gpui::FontWeight::BOLD).child(tsk.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string())).child(div().text_xs().text_color(t.muted).child(tsk.get("command").and_then(|v| v.as_str()).unwrap_or("").to_string())))
                                .child(div().flex().gap_1p5()
                                    .child(self.render_button("Run", t.ok_bg, t.ok, t.ok).on_click(cx.listener(move |this, _, _, cx| {
                                        match watchdog::execute_task_with_security(&this.base_dir, &t_clone, false) {
                                            Ok((ec, out)) => this.notify_toast(format!("Exit {ec}: {}", out.chars().take(80).collect::<String>()), false, cx),
                                            Err(e) => this.notify_toast(format!("{e}"), true, cx),
                                        }
                                    })))
                                    .child(self.render_button("Delete", t.danger_bg, t.danger, t.danger).on_click(cx.listener(move |this, _, _, cx| {
                                        let tp = watchdog::tasks_file(&this.base_dir);
                                        let mut list = security::read_json_retry(&tp, json!([])).as_array().cloned().unwrap_or_default();
                                        list.retain(|x| x.get("id").and_then(|v| v.as_str()) != Some(&tid_d));
                                        let _ = security::write_json_atomic(&tp, &Value::Array(list.clone()));
                                        this.tasks_list = list;
                                        cx.notify();
                                    }))))
                        })),
                )
                .child(
                    card_box(t)
                        .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child("Command Templates"))
                        .child(div().grid().grid_cols(2).gap_2().child(self.inp_tpl_name.clone()).child(self.inp_tpl_cmd.clone()))
                        .child(div().child(self.render_button("Add Template", t.accent_indigo_bg, t.accent_indigo, t.accent_indigo).on_click(cx.listener(|this, _, _, cx| {
                            let name = this.inp_tpl_name.read(cx).value();
                            let tpl = this.inp_tpl_cmd.read(cx).value();
                            if name.trim().is_empty() || tpl.trim().is_empty() { return; }
                            let rb: [u8; 3] = rand::random();
                            let tp = this.base_dir.join("templates.json");
                            let mut list = security::read_json_retry(&tp, json!([])).as_array().cloned().unwrap_or_default();
                            list.push(json!({"id": format!("tpl_{}", hex::encode(rb)), "name": name, "template": tpl, "cwd": "", "created_at": security::iso_now()}));
                            let _ = security::write_json_atomic(&tp, &Value::Array(list.clone()));
                            this.templates_list = list;
                            this.notify_toast("Template saved", false, cx);
                        }))))
                        .children(self.templates_list.iter().map(|tpl| {
                            let id = tpl.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            div()
                                .px_3().py_2().rounded(px(9.0)).bg(t.panel).flex().justify_between().items_center()
                                .child(div().flex().gap_2().child(div().text_xs().font_weight(gpui::FontWeight::BOLD).child(tpl.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string())).child(div().text_xs().text_color(t.muted).child(tpl.get("template").and_then(|v| v.as_str()).unwrap_or("").to_string())))
                                .child(self.render_button("Delete", t.danger_bg, t.danger, t.danger).on_click(cx.listener(move |this, _, _, cx| {
                                    let tp = this.base_dir.join("templates.json");
                                    let mut list = security::read_json_retry(&tp, json!([])).as_array().cloned().unwrap_or_default();
                                    list.retain(|x| x.get("id").and_then(|v| v.as_str()) != Some(&id));
                                    let _ = security::write_json_atomic(&tp, &Value::Array(list.clone()));
                                    this.templates_list = list;
                                    cx.notify();
                                })))
                        })),
                )
                .into_any_element(),
            WorkspaceSub::Gallery => div()
                .flex()
                .flex_col()
                .gap_4()
                .child(
                    card_box(t)
                        .child(div().flex().justify_between().child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(format!("Screenshot Gallery ({})", self.shots_list.len()))).child(self.render_button(self.tr("btn_refresh"), t.panel, t.text, t.border_strong).on_click(cx.listener(|this, _, _, cx| { this.refresh_shots(); cx.notify(); }))))
                        .when(self.shots_list.is_empty(), |d| d.child(div().text_xs().text_color(t.muted).child("No screenshots in shots/ yet.")))
                        .child(
                            div()
                                .grid()
                                .grid_cols(3)
                                .gap_3()
                                .children(self.shots_list.iter().take(12).map(|s| {
                                    let name = s.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                    let path_s = s.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                    let nm_del = name.clone();
                                    let kb = s.get("size_kb").and_then(|v| v.as_f64()).unwrap_or(0.0);
                                    div()
                                        .p_2()
                                        .rounded(px(12.0))
                                        .bg(t.panel)
                                        .border_1()
                                        .border_color(t.border)
                                        .flex()
                                        .flex_col()
                                        .gap_1p5()
                                        .child(img(PathBuf::from(path_s)).w_full().h(px(120.0)).rounded(px(8.0)))
                                        .child(div().flex().justify_between().items_center().child(div().text_xs().text_color(t.text_2).overflow_hidden().child(format!("{name} ({kb:.1} KB)"))).child(self.render_button("Del", t.danger_bg, t.danger, t.danger).on_click(cx.listener(move |this, _, _, cx| {
                                            let _ = fs::remove_file(this.base_dir.join("shots").join(&nm_del));
                                            this.refresh_shots();
                                            cx.notify();
                                        }))))
                                })),
                        ),
                )
                .child(
                    card_box(t)
                        .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(format!("Background Jobs ({})", self.jobs_list.len())))
                        .children(self.jobs_list.iter().take(15).map(|j| {
                            let jid = j.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            let jid_l = jid.clone();
                            let jid_s = jid.clone();
                            div()
                                .px_3().py_2().rounded(px(9.0)).bg(t.panel).flex().justify_between().items_center()
                                .child(div().flex().gap_2().child(self.badge(j.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string(), t.accent_indigo_bg, t.accent_indigo)).child(div().text_xs().font_weight(gpui::FontWeight::BOLD).child(jid)).child(div().text_xs().text_color(t.muted).child(j.get("label").and_then(|v| v.as_str()).unwrap_or("").to_string())))
                                .child(div().flex().gap_1p5()
                                    .child(self.render_button("Log", t.card, t.text_2, t.border_strong).on_click(cx.listener(move |this, _, _, cx| {
                                        this.job_tail_output = gpa_core::tools::jobs::get_job_output(&this.base_dir, &jid_l, 80);
                                        cx.notify();
                                    })))
                                    .child(self.render_button("Stop", t.danger_bg, t.danger, t.danger).on_click(cx.listener(move |this, _, _, cx| {
                                        let _ = supervisor::get_supervisor(&this.base_dir).cancel_job(&jid_s);
                                        this.jobs_list = supervisor::get_supervisor(&this.base_dir).list_jobs(50);
                                        cx.notify();
                                    }))))
                        }))
                        .when(!self.job_tail_output.is_empty(), |d| {
                            d.child(div().p_3().rounded(px(10.0)).bg(t.term_bg).text_xs().text_color(t.term_fg).child(self.job_tail_output.clone()))
                        }),
                )
                .into_any_element(),
        };

        div().flex().flex_col().gap_4().child(subtabs).child(inner).into_any_element()
    }

    pub fn render_settings(&self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let force_ow = config::get_bool(&self.cfg, "tunnel.force_overwrite", false);
        let rec_args = config::get_bool(&self.cfg, "logging.record_tool_args", true);
        let rec_dur = config::get_bool(&self.cfg, "logging.record_duration", true);

        div()
            .flex()
            .flex_col()
            .gap_4()
            .when(!self.restart_banner_keys.is_empty(), |d| {
                d.child(
                    div()
                        .p_3()
                        .rounded(px(12.0))
                        .bg(t.warn_bg)
                        .border_1()
                        .border_color(t.warn)
                        .flex()
                        .justify_between()
                        .items_center()
                        .child(div().text_xs().text_color(t.warn).child(format!("Restart required for: {}", self.restart_banner_keys.join(", "))))
                        .child(self.render_button("Restart Now", t.warn, rgb(0xFFFFFF), t.warn).on_click(cx.listener(|this, _, _, cx| {
                            let _ = lifecycle::start_agent(&this.base_dir);
                            this.restart_banner_keys.clear();
                            this.notify_toast("Restart triggered", false, cx);
                        }))),
                )
            })
            .child(
                card_box(t)
                    .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child("Server & Admin Settings"))
                    .child(div().grid().grid_cols(3).gap_2().child(self.inp_set_name.clone()).child(self.inp_set_host.clone()).child(self.inp_set_port.clone()))
                    .child(div().grid().grid_cols(4).gap_2().child(self.inp_set_idle.clone()).child(self.inp_set_max_out.clone()).child(self.inp_set_admin_port.clone()).child(self.inp_set_session_min.clone())),
            )
            .child(
                card_box(t)
                    .child(div().flex().justify_between().child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child("Tunnel & Tailscale")).child(self.render_button("Check Tailscale Status", t.panel, t.text, t.border_strong).on_click(cx.listener(|this, _, _, cx| {
                        this.tailscale_status_json = serde_json::to_string_pretty(&tailscale::get_live_status(&this.base_dir)).unwrap_or_default();
                        cx.notify();
                    }))))
                    .child(div().grid().grid_cols(4).gap_2().child(self.inp_set_tunnel_mode.clone()).child(self.inp_set_target_port.clone()).child(self.inp_set_expose.clone()).child(self.inp_set_https_port.clone()))
                    .child(div().child(self.render_button(format!("Force Overwrite: {}", if force_ow { "ON" } else { "OFF" }), if force_ow { t.warn_bg } else { t.panel }, if force_ow { t.warn } else { t.text_2 }, t.border_strong).on_click(cx.listener(move |this, _, _, cx| {
                        if let Ok(nc) = config::patch_to(&this.base_dir, &json!({"tunnel": {"force_overwrite": !force_ow}})) { this.cfg = nc; cx.notify(); }
                    }))))
                    .when(!self.tailscale_status_json.is_empty(), |d| d.child(div().p_3().rounded(px(10.0)).bg(t.term_bg).text_xs().text_color(t.term_fg).child(self.tailscale_status_json.clone()))),
            )
            .child(
                card_box(t)
                    .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child("Logging & Obsidian (Hot-Reload)"))
                    .child(div().grid().grid_cols(3).gap_2().child(self.inp_set_audit_max.clone()).child(self.inp_set_obs_vault.clone()).child(self.inp_set_obs_export.clone()))
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(self.render_button(format!("Record Args: {}", if rec_args { "ON" } else { "OFF" }), t.panel, t.text_2, t.border_strong).on_click(cx.listener(move |this, _, _, cx| {
                                if let Ok(nc) = config::patch_to(&this.base_dir, &json!({"logging": {"record_tool_args": !rec_args}})) { this.cfg = nc; cx.notify(); }
                            })))
                            .child(self.render_button(format!("Record Duration: {}", if rec_dur { "ON" } else { "OFF" }), t.panel, t.text_2, t.border_strong).on_click(cx.listener(move |this, _, _, cx| {
                                if let Ok(nc) = config::patch_to(&this.base_dir, &json!({"logging": {"record_duration": !rec_dur}})) { this.cfg = nc; cx.notify(); }
                            }))),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap_2()
                    .child(self.render_button(self.tr("settings_save_btn"), t.accent_blue, rgb(0xFFFFFF), t.accent_blue).on_click(cx.listener(|this, _, _, cx| {
                        let old = this.cfg.clone();
                        let patch = json!({
                            "server": {
                                "name": this.inp_set_name.read(cx).value(),
                                "host": this.inp_set_host.read(cx).value(),
                                "port": this.inp_set_port.read(cx).value().parse::<i64>().unwrap_or(8767),
                                "session_idle_timeout": this.inp_set_idle.read(cx).value().parse::<i64>().unwrap_or(1800),
                                "max_output_chars": this.inp_set_max_out.read(cx).value().parse::<i64>().unwrap_or(50000),
                            },
                            "tunnel": {
                                "mode": this.inp_set_tunnel_mode.read(cx).value(),
                                "target_port": this.inp_set_target_port.read(cx).value().parse::<i64>().unwrap_or(8767),
                                "expose": this.inp_set_expose.read(cx).value(),
                                "https_port": this.inp_set_https_port.read(cx).value().parse::<i64>().unwrap_or(443),
                            },
                            "admin": {
                                "port": this.inp_set_admin_port.read(cx).value().parse::<i64>().unwrap_or(8768),
                                "session_minutes": this.inp_set_session_min.read(cx).value().parse::<i64>().unwrap_or(120),
                            },
                            "logging": {
                                "audit_max_bytes": this.inp_set_audit_max.read(cx).value().parse::<i64>().unwrap_or(10_485_760),
                            },
                            "features": {
                                "obsidian_vault_dir": this.inp_set_obs_vault.read(cx).value(),
                                "obsidian_export_dir": this.inp_set_obs_export.read(cx).value(),
                            }
                        });
                        match config::patch_to(&this.base_dir, &patch) {
                            Ok(nc) => {
                                watchdog::sync_runtime_from_config(&this.base_dir, &nc);
                                this.restart_banner_keys = config::diff_restart_keys(&old, &nc);
                                this.cfg = nc;
                                this.notify_toast("Settings saved", false, cx);
                            }
                            Err(e) => this.notify_toast(format!("{e}"), true, cx),
                        }
                    })))
                    .child(self.render_button(self.tr("settings_reset_btn"), t.danger_bg, t.danger, t.danger).on_click(cx.listener(|this, _, _, cx| {
                        match config::reset_defaults(&this.base_dir) {
                            Ok(_) => {
                                ToolRegistry::clear_all_external();
                                this.refresh_all(cx);
                                this.notify_toast("Config reset to v2 defaults", false, cx);
                            }
                            Err(e) => this.notify_toast(format!("{e}"), true, cx),
                        }
                    }))),
            )
            .into_any_element()
    }

    pub fn render_logs(&self, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let subtabs = div()
            .flex()
            .gap_2()
            .child(subtab_pill("log-sys", "System Logs", self.logs_sub == LogsSub::System, t).on_click(cx.listener(|this, _, _, cx| { this.logs_sub = LogsSub::System; this.refresh_logs_only(); cx.notify(); })))
            .child(subtab_pill("log-aud", "Audit Log", self.logs_sub == LogsSub::Audit, t).on_click(cx.listener(|this, _, _, cx| { this.logs_sub = LogsSub::Audit; this.refresh_logs_only(); cx.notify(); })))
            .child(subtab_pill("log-sts", "Tool Stats", self.logs_sub == LogsSub::Stats, t).on_click(cx.listener(|this, _, _, cx| {
                this.logs_sub = LogsSub::Stats;
                this.tool_stats = admin_server::tool_usage_stats(&this.base_dir, 7);
                cx.notify();
            })))
            .child(subtab_pill("log-doc", "Doctor", self.logs_sub == LogsSub::Doctor, t).on_click(cx.listener(|this, _, _, cx| {
                this.logs_sub = LogsSub::Doctor;
                if this.doctor_report.is_none() {
                    this.doctor_report = Some(doctor::run_doctor(&this.base_dir));
                }
                cx.notify();
            })));

        let inner: AnyElement = match self.logs_sub {
            LogsSub::System => card_box(t)
                .child(div().flex().flex_wrap().gap_1p5().children(admin_server::ALLOWED_LOG_FILES.iter().map(|lf| {
                    let f = *lf;
                    let act = self.selected_log_file == f;
                    self.render_button(f, if act { t.accent_blue_bg } else { t.panel }, if act { t.accent_blue } else { t.text_2 }, if act { t.accent_blue } else { t.border })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.selected_log_file = f.to_string();
                            this.refresh_logs_only();
                            cx.notify();
                        }))
                })))
                .child(
                    div()
                        .flex()
                        .justify_between()
                        .items_center()
                        .child(self.badge(if self.log_live { "LIVE" } else { "PAUSED" }, if self.log_live { t.live_emerald_bg } else { t.muted_bg }, if self.log_live { t.live_emerald } else { t.muted }))
                        .child(
                            div()
                                .flex()
                                .gap_1p5()
                                .child(self.render_button(if self.log_live { "Pause" } else { "Resume" }, t.panel, t.text_2, t.border_strong).on_click(cx.listener(|this, _, _, cx| { this.log_live = !this.log_live; cx.notify(); })))
                                .child(self.render_button(self.tr("btn_refresh"), t.panel, t.text, t.border_strong).on_click(cx.listener(|this, _, _, cx| { this.refresh_logs_only(); cx.notify(); }))),
                        ),
                )
                .child(
                    div()
                        .p_3()
                        .rounded(px(10.0))
                        .bg(t.term_bg)
                        .border_1()
                        .border_color(t.term_border)
                        .text_xs()
                        .text_color(t.term_fg)
                        .child(if self.system_log_lines.is_empty() {
                            format!("(no lines in {})", self.selected_log_file)
                        } else {
                            self.system_log_lines.join("\n")
                        }),
                )
                .into_any_element(),
            LogsSub::Audit => {
                let q = self.inp_audit_q.read(cx).value().to_ascii_lowercase();
                let rows: Vec<_> = self
                    .audit_entries
                    .iter()
                    .filter(|e| {
                        q.is_empty()
                            || e.get("tool").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase().contains(&q)
                            || e.get("detail").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase().contains(&q)
                    })
                    .take(150)
                    .collect();
                card_box(t)
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(div().flex_1().child(self.inp_audit_q.clone()))
                            .child(self.render_button("Export CSV", t.panel, t.text, t.border_strong).on_click(cx.listener(|this, _, _, cx| {
                                let exp = this.base_dir.join("exports");
                                let _ = fs::create_dir_all(&exp);
                                let out_p = exp.join("actions-audit.csv");
                                let mut csv = String::from("timestamp,tool,detail\n");
                                for e in &this.audit_entries {
                                    csv.push_str(&format!("\"{}\",\"{}\",\"{}\"\n", e["timestamp"].as_str().unwrap_or(""), e["tool"].as_str().unwrap_or(""), e["detail"].as_str().unwrap_or("").replace('"', "\"\"")));
                                }
                                let _ = fs::write(&out_p, csv);
                                this.notify_toast(format!("Exported {}", out_p.display()), false, cx);
                            })))
                            .child(self.render_button("Export JSON", t.panel, t.text, t.border_strong).on_click(cx.listener(|this, _, _, cx| {
                                let exp = this.base_dir.join("exports");
                                let _ = fs::create_dir_all(&exp);
                                let out_p = exp.join("actions-audit.json");
                                let _ = fs::write(&out_p, serde_json::to_string_pretty(&this.audit_entries).unwrap_or_default());
                                this.notify_toast(format!("Exported {}", out_p.display()), false, cx);
                            }))),
                    )
                    .children(rows.into_iter().map(|e| {
                        div()
                            .px_3().py_1p5().rounded(px(9.0)).bg(t.panel).flex().items_center().gap_3()
                            .child(self.badge(e["tool"].as_str().unwrap_or("log").to_string(), t.accent_indigo_bg, t.accent_indigo))
                            .child(div().text_xs().text_color(t.muted).child(e["timestamp"].as_str().unwrap_or("").to_string()))
                            .child(div().flex_1().text_xs().text_color(t.text_2).overflow_hidden().child(e["detail"].as_str().unwrap_or("").to_string()))
                    }))
                    .into_any_element()
            }
            LogsSub::Stats => {
                let top = self.tool_stats.get("top_tools").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                let max_calls = top.iter().filter_map(|x| x.get("calls").and_then(|v| v.as_u64())).max().unwrap_or(1).max(1);
                card_box(t)
                    .child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child(format!("Tool Usage Stats (Total: {})", self.tool_stats.get("total_calls").and_then(|v| v.as_u64()).unwrap_or(0))))
                    .children(top.into_iter().map(|item| {
                        let calls = item.get("calls").and_then(|v| v.as_u64()).unwrap_or(0);
                        let frac = (calls as f32 / max_calls as f32).clamp(0.03, 1.0);
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(div().w(px(160.0)).text_xs().child(item.get("tool").and_then(|v| v.as_str()).unwrap_or("").to_string()))
                            .child(div().flex_1().h(px(14.0)).rounded(px(7.0)).bg(t.muted_bg).overflow_hidden().child(div().h_full().w(px(frac * 360.0)).bg(t.accent_blue)))
                            .child(div().w(px(40.0)).text_xs().text_color(t.muted).child(calls.to_string()))
                    }))
                    .into_any_element()
            }
            LogsSub::Doctor => {
                let rep = self.doctor_report.clone().unwrap_or_else(|| json!({"overall": "?", "checks": []}));
                let overall = rep.get("overall").and_then(|v| v.as_str()).unwrap_or("?").to_string();
                let checks = rep.get("checks").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                card_box(t)
                    .child(
                        div()
                            .flex()
                            .justify_between()
                            .items_center()
                            .child(div().flex().items_center().gap_2().child(div().text_sm().font_weight(gpui::FontWeight::BOLD).child("System Doctor")).child(self.badge(overall.clone(), if overall == "PASS" { t.ok_bg } else if overall == "FAIL" { t.danger_bg } else { t.warn_bg }, if overall == "PASS" { t.ok } else if overall == "FAIL" { t.danger } else { t.warn })))
                            .child(
                                div()
                                    .flex()
                                    .gap_2()
                                    .child(self.render_button("Run Doctor", t.accent_blue, rgb(0xFFFFFF), t.accent_blue).on_click(cx.listener(|this, _, _, cx| {
                                        this.doctor_report = Some(doctor::run_doctor(&this.base_dir));
                                        this.notify_toast("Doctor diagnostics complete", false, cx);
                                    })))
                                    .child(self.render_button("Export Zip Bundle", t.panel, t.text, t.border_strong).on_click(cx.listener(|this, _, _, cx| {
                                        match doctor::write_diagnostic_bundle(&this.base_dir, None) {
                                            Ok(p) => this.notify_toast(format!("Wrote {}", p.display()), false, cx),
                                            Err(e) => this.notify_toast(format!("{e}"), true, cx),
                                        }
                                    }))),
                            ),
                    )
                    .children(checks.into_iter().map(|c| {
                        let st = c.get("status").and_then(|v| v.as_str()).unwrap_or("?");
                        let (bg, fg) = match st {
                            "PASS" => (t.ok_bg, t.ok),
                            "FAIL" => (t.danger_bg, t.danger),
                            _ => (t.warn_bg, t.warn),
                        };
                        div()
                            .px_3().py_1p5().rounded(px(9.0)).bg(t.panel).flex().items_center().gap_3()
                            .child(self.badge(st.to_string(), bg, fg))
                            .child(div().w(px(100.0)).text_xs().text_color(t.muted).child(c.get("category").and_then(|v| v.as_str()).unwrap_or("").to_string()))
                            .child(div().w(px(160.0)).text_xs().font_weight(gpui::FontWeight::BOLD).child(c.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string()))
                            .child(div().flex_1().text_xs().text_color(t.text_2).overflow_hidden().child(c.get("detail").and_then(|v| v.as_str()).unwrap_or("").to_string()))
                    }))
                    .into_any_element()
            }
        };

        let _ = Map::<String, Value>::new();
        div().flex().flex_col().gap_4().child(subtabs).child(inner).into_any_element()
    }
}

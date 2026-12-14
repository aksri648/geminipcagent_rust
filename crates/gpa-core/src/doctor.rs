use crate::capabilities;
use crate::config;
use crate::platform;
use crate::security;
use crate::supervisor;
use crate::tailscale;
use crate::watchdog;
use anyhow::Result;
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const BUNDLE_ALLOWLIST_LOGS: &[&str] = &["server.err.log", "watchdog.log", "tunnel.log"];

fn make_check(category: &str, name: &str, status: &str, detail: impl Into<String>) -> Value {
    json!({
        "category": category,
        "name": name,
        "status": status,
        "detail": detail.into(),
    })
}

fn tcp_probe(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(500),
    )
    .is_ok()
}

pub fn run_doctor(base_dir: &Path) -> Value {
    let cfg_val = config::load_from(base_dir, false);
    let mut checks = Vec::new();

    // System
    let (ram_pct, ram_total, ram_free) = platform::memory_info();
    checks.push(make_check(
        "System",
        "OS & Runtime",
        "PASS",
        format!(
            "{} | rust-{}",
            platform::os_description(),
            env!("CARGO_PKG_VERSION")
        ),
    ));
    checks.push(make_check(
        "System",
        "Memory",
        if ram_pct < 90.0 { "PASS" } else { "WARN" },
        format!("{ram_pct}% used ({ram_free:.1} GiB free / {ram_total:.1} GiB total)"),
    ));
    checks.push(make_check(
        "System",
        "Disk Space",
        "PASS",
        format!("disks: {}", platform::disk_info()),
    ));

    // Processes
    let srv_port = config::get_i64(&cfg_val, "server.port", 8767) as u16;
    let adm_port = config::get_i64(&cfg_val, "admin.port", 8768) as u16;
    checks.push(make_check(
        "Processes",
        "MCP Server Port",
        if tcp_probe(srv_port) { "PASS" } else { "WARN" },
        format!("127.0.0.1:{srv_port} {}", if tcp_probe(srv_port) { "listening" } else { "not listening" }),
    ));
    checks.push(make_check(
        "Processes",
        "Admin Dashboard Port",
        if tcp_probe(adm_port) { "PASS" } else { "WARN" },
        format!("127.0.0.1:{adm_port} {}", if tcp_probe(adm_port) { "listening" } else { "not listening" }),
    ));
    let hb = watchdog::read_heartbeat(base_dir);
    let hb_ts = hb.get("ts").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let hb_age = if hb_ts > 0.0 {
        security::now_secs() - hb_ts
    } else {
        -1.0
    };
    checks.push(make_check(
        "Processes",
        "Watchdog Heartbeat",
        if hb_age >= 0.0 && hb_age < 90.0 { "PASS" } else { "WARN" },
        if hb_age >= 0.0 {
            format!("last heartbeat {hb_age:.1}s ago")
        } else {
            "no heartbeat recorded yet".to_string()
        },
    ));

    // Networking
    let mode = config::get_str(&cfg_val, "tunnel.mode", "tailscale");
    if mode == "tailscale" {
        let ts = tailscale::get_live_status(base_dir);
        let avail = ts.get("available").and_then(|v| v.as_bool()).unwrap_or(false);
        let conflict = ts.get("conflict").and_then(|v| v.as_bool()).unwrap_or(false);
        checks.push(make_check(
            "Networking",
            "Tailscale",
            if !avail {
                "WARN"
            } else if conflict {
                "FAIL"
            } else {
                "PASS"
            },
            if !avail {
                ts.get("reason").and_then(|v| v.as_str()).unwrap_or("unavailable").to_string()
            } else if conflict {
                ts.get("conflict_reason").and_then(|v| v.as_str()).unwrap_or("port conflict").to_string()
            } else {
                format!("status={} url={}", ts.get("port_status").and_then(|v| v.as_str()).unwrap_or("ok"), ts.get("public_url").and_then(|v| v.as_str()).unwrap_or(""))
            },
        ));
    } else {
        checks.push(make_check("Networking", "Tunnel Mode", "PASS", format!("mode={mode}")));
    }

    // Security
    let recovery = config::get_bool(&cfg_val, "_recovery_mode", false);
    checks.push(make_check(
        "Security",
        "Config Integrity",
        if recovery { "FAIL" } else { "PASS" },
        if recovery {
            "config.json entered Safe Recovery Mode!"
        } else {
            "config.json parsed and validated cleanly"
        },
    ));
    let auth_mode = config::get_str(&cfg_val, "auth.mode", "oauth");
    checks.push(make_check(
        "Security",
        "Auth Mode",
        if auth_mode == "oauth" { "PASS" } else { "WARN" },
        format!("auth.mode={auth_mode}"),
    ));
    let admin_tok = config::read_token_file(base_dir, &config::get_str(&cfg_val, "admin.token_file", "admin-token.txt"));
    checks.push(make_check(
        "Security",
        "Admin Token",
        if admin_tok.len() >= 16 { "PASS" } else { "WARN" },
        if admin_tok.is_empty() {
            "admin-token.txt missing or empty"
        } else if admin_tok.len() < 16 {
            "admin-token.txt is short (<16 chars)"
        } else {
            "admin-token.txt present"
        },
    ));
    let smode = config::get_str(&cfg_val, "security.access_scope.mode", "project");
    let projects_empty = cfg_val
        .pointer("/security/access_scope/allowed_projects")
        .and_then(|v| v.as_array())
        .map(|a| a.is_empty())
        .unwrap_or(true);
    checks.push(make_check(
        "Security",
        "Access Scope",
        if matches!(smode.as_str(), "project" | "combined") && projects_empty {
            "WARN"
        } else {
            "PASS"
        },
        format!("mode={smode} projects_configured={}", !projects_empty),
    ));

    // GUI
    let caps = capabilities::get_platform_capabilities();
    checks.push(make_check(
        "GUI",
        "Display Server",
        if caps.has_display { "PASS" } else { "WARN" },
        format!("{} ({})", caps.display_server, caps.os_label),
    ));
    checks.push(make_check(
        "GUI",
        "Capabilities",
        "PASS",
        format!(
            "screenshot={}({}) clipboard={}({}) windows={}({}) browser={}",
            caps.screenshot,
            caps.screenshot_backend,
            caps.clipboard,
            caps.clipboard_backend,
            caps.window_management,
            caps.window_backend,
            caps.browser
        ),
    ));

    // Endpoints
    checks.push(make_check(
        "Endpoints",
        "MCP Local URL",
        "PASS",
        format!("http://127.0.0.1:{srv_port}/mcp"),
    ));
    checks.push(make_check(
        "Endpoints",
        "Admin Local URL",
        "PASS",
        format!("http://127.0.0.1:{adm_port}"),
    ));

    let pass = checks.iter().filter(|c| c["status"] == "PASS").count();
    let warn = checks.iter().filter(|c| c["status"] == "WARN").count();
    let fail = checks.iter().filter(|c| c["status"] == "FAIL").count();
    let overall = if fail > 0 {
        "FAIL"
    } else if warn > 0 {
        "WARN"
    } else {
        "PASS"
    };

    json!({
        "overall": overall,
        "generated_at": security::iso_now(),
        "version": config::get_app_version(base_dir),
        "summary": { "pass": pass, "warn": warn, "fail": fail, "total": checks.len() },
        "checks": checks,
    })
}

pub fn format_doctor_report(report: &Value) -> String {
    let mut lines = vec![format!(
        "Gemini PC Agent Doctor — Overall: {} (v{})",
        report.get("overall").and_then(|v| v.as_str()).unwrap_or("?"),
        report.get("version").and_then(|v| v.as_str()).unwrap_or("?")
    )];
    if let Some(arr) = report.get("checks").and_then(|v| v.as_array()) {
        for c in arr {
            lines.push(format!(
                "  [{}] {}: {} — {}",
                c.get("status").and_then(|v| v.as_str()).unwrap_or("?"),
                c.get("category").and_then(|v| v.as_str()).unwrap_or(""),
                c.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                c.get("detail").and_then(|v| v.as_str()).unwrap_or("")
            ));
        }
    }
    lines.join("\n")
}

/// Minimal pure-Rust ZIP writer (STORE method, CRC32) for redacted diagnostic bundles.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn write_zip(path: &Path, entries: &[(&str, Vec<u8>)]) -> Result<()> {
    if let Some(par) = path.parent() {
        fs::create_dir_all(par)?;
    }
    let mut fh = File::create(path)?;
    let mut central = Vec::new();
    let mut offset = 0u32;

    for (name, data) in entries {
        let name_b = name.as_bytes();
        let crc = crc32(data);
        let len = data.len() as u32;

        // Local file header
        fh.write_all(&0x0403_4b50u32.to_le_bytes())?;
        fh.write_all(&20u16.to_le_bytes())?;
        fh.write_all(&0u16.to_le_bytes())?;
        fh.write_all(&0u16.to_le_bytes())?; // STORE
        fh.write_all(&0u16.to_le_bytes())?;
        fh.write_all(&0u16.to_le_bytes())?;
        fh.write_all(&crc.to_le_bytes())?;
        fh.write_all(&len.to_le_bytes())?;
        fh.write_all(&len.to_le_bytes())?;
        fh.write_all(&(name_b.len() as u16).to_le_bytes())?;
        fh.write_all(&0u16.to_le_bytes())?;
        fh.write_all(name_b)?;
        fh.write_all(data)?;

        // Central directory entry
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_b);

        offset = offset
            .saturating_add(30)
            .saturating_add(name_b.len() as u32)
            .saturating_add(len);
    }

    let cd_size = central.len() as u32;
    fh.write_all(&central)?;
    fh.write_all(&0x0605_4b50u32.to_le_bytes())?;
    fh.write_all(&0u16.to_le_bytes())?;
    fh.write_all(&0u16.to_le_bytes())?;
    fh.write_all(&(entries.len() as u16).to_le_bytes())?;
    fh.write_all(&(entries.len() as u16).to_le_bytes())?;
    fh.write_all(&cd_size.to_le_bytes())?;
    fh.write_all(&offset.to_le_bytes())?;
    fh.write_all(&0u16.to_le_bytes())?;
    Ok(())
}

pub fn write_diagnostic_bundle(base_dir: &Path, output: Option<&Path>) -> Result<PathBuf> {
    let report = run_doctor(base_dir);
    let cfg_red = config::get_redacted(base_dir);
    let cfg_str = security::sanitize_output(base_dir, &serde_json::to_string_pretty(&cfg_red)?);
    let mut entries: Vec<(&str, Vec<u8>)> = vec![
        ("doctor.json", serde_json::to_vec_pretty(&report)?),
        ("config.redacted.json", cfg_str.into_bytes()),
    ];
    let log_bufs: Vec<(&str, Vec<u8>)> = BUNDLE_ALLOWLIST_LOGS
        .iter()
        .filter_map(|name| {
            let p = security::logs_dir(base_dir).join(name);
            if p.is_file() {
                let tail = supervisor::tail_log_file(&p, 200, 65_536);
                let safe = security::sanitize_output(base_dir, &tail);
                Some((*name, safe.into_bytes()))
            } else {
                None
            }
        })
        .collect();
    for (n, b) in log_bufs {
        entries.push((n, b));
    }
    let out_path = output.map(PathBuf::from).unwrap_or_else(|| {
        let stamp = jiff::Zoned::now().strftime("%Y%m%d_%H%M%S").to_string();
        base_dir.join(format!("diagnostic_bundle_{stamp}.zip"))
    });
    write_zip(&out_path, &entries)?;
    Ok(out_path)
}

pub fn run_doctor_cli(base_dir: &Path, args: &[String]) -> Result<()> {
    let as_json = args.iter().any(|a| a == "--json");
    let bundle = args.iter().any(|a| a == "--bundle");
    let output = args
        .windows(2)
        .find(|w| w[0] == "--output")
        .map(|w| PathBuf::from(&w[1]));
    if bundle {
        let p = write_diagnostic_bundle(base_dir, output.as_deref())?;
        println!("Diagnostic bundle written: {}", p.display());
        return Ok(());
    }
    let report = run_doctor(base_dir);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{}", format_doctor_report(&report));
    }
    if report["overall"] == "FAIL" {
        std::process::exit(1);
    }
    Ok(())
}

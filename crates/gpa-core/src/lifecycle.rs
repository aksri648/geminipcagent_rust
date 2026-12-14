use crate::config;
use crate::platform;
use crate::security;
use crate::tailscale;
use crate::watchdog;
use anyhow::Result;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use rand::RngCore;
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::process::{Command, Stdio};

pub fn generate_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut buf);
    B64URL.encode(&buf)
}

pub fn rotate_token_file(base: &Path, is_admin: bool, force: bool) -> Result<String> {
    let fname = if is_admin {
        "admin-token.txt"
    } else {
        "secret-token.txt"
    };
    let path = base.join(fname);
    if path.is_file() && !force {
        let cur = fs::read_to_string(&path)?.trim().to_string();
        if !cur.is_empty() {
            return Ok(cur);
        }
    }
    let tok = generate_token(32);
    fs::write(&path, format!("{tok}\n"))?;
    let _ = platform::restrict_file_permissions(&path);
    security::audit_log(
        base,
        "token_rotated",
        &format!("file={fname} force={force}"),
    );
    Ok(tok)
}

pub fn start_agent(base: &Path) -> Result<String> {
    let logs = security::logs_dir(base);
    fs::create_dir_all(&logs)?;
    let cfg_val = config::load_from(base, true);
    let _ = rotate_token_file(base, false, false)?;
    let _ = rotate_token_file(base, true, false)?;

    // Stop stale watchdog first
    let _ = stop_agent(base);

    let exe = std::env::current_exe()?;
    let out_fh = OpenOptions::new()
        .create(true)
        .append(true)
        .open(logs.join("watchdog.out.log"))?;
    let err_fh = OpenOptions::new()
        .create(true)
        .append(true)
        .open(logs.join("watchdog.err.log"))?;
    let child = Command::new(exe)
        .arg("watchdog")
        .current_dir(base)
        .env("GPA_BASE_DIR", base)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_fh))
        .stderr(Stdio::from(err_fh))
        .spawn()?;

    if config::get_str(&cfg_val, "tunnel.mode", "tailscale") == "tailscale" {
        let _ = tailscale::safe_apply_tunnel(base);
    }
    Ok(format!("Started Gemini PC Agent watchdog (pid={})", child.id()))
}

pub fn stop_agent(base: &Path) -> Result<String> {
    let logs = security::logs_dir(base);
    let _ = fs::create_dir_all(&logs);
    let _ = fs::write(logs.join(".watchdog-stop"), "stop\n");
    for pid_name in ["watchdog.pid", "server.pid", "admin.pid"] {
        let p = logs.join(pid_name);
        if let Ok(txt) = fs::read_to_string(&p)
            && let Ok(pid) = txt.trim().parse::<u32>()
            && platform::pid_exists(pid)
        {
            if pid_name == "server.pid" {
                watchdog::graceful_stop_process(base, pid, 5);
            } else {
                let _ = platform::terminate_pid(pid, false);
                std::thread::sleep(std::time::Duration::from_millis(300));
                if platform::pid_exists(pid) {
                    let _ = platform::terminate_pid(pid, true);
                }
            }
        }
        let _ = fs::remove_file(&p);
    }
    let _ = fs::remove_file(logs.join(".watchdog-stop"));
    Ok("Stopped Gemini PC Agent processes.".to_string())
}

pub fn status_summary(base: &Path) -> serde_json::Value {
    let cfg_val = config::load_from(base, false);
    let srv_port = config::get_i64(&cfg_val, "server.port", 8767) as u16;
    let adm_port = config::get_i64(&cfg_val, "admin.port", 8768) as u16;
    let hb = watchdog::read_heartbeat(base);
    let hb_ts = hb.get("ts").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let wd_age = if hb_ts > 0.0 {
        Some((security::now_secs() - hb_ts).max(0.0))
    } else {
        None
    };
    json!({
        "mcp_port": srv_port,
        "mcp_alive": watchdog::port_alive(srv_port),
        "admin_port": adm_port,
        "admin_alive": watchdog::port_alive(adm_port),
        "watchdog_alive": wd_age.map(|a| a < 90.0).unwrap_or(false),
        "heartbeat_age_sec": wd_age,
        "tunnel": tailscale::get_live_status(base),
    })
}

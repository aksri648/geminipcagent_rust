use crate::config;
use crate::platform;
use crate::security;
use crate::supervisor;
use crate::tailscale;
use anyhow::{Result, bail};
use jiff::Zoned;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static KEY_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

pub fn tasks_file(base: &Path) -> PathBuf {
    base.join("tasks.json")
}

pub fn heartbeat_file(base: &Path) -> PathBuf {
    security::logs_dir(base).join("heartbeat.json")
}

pub fn state_file(base: &Path) -> PathBuf {
    security::logs_dir(base).join("watchdog-state.json")
}

pub fn runtime_file(base: &Path) -> PathBuf {
    security::logs_dir(base).join("runtime.json")
}

pub fn watchdog_log_file(base: &Path) -> PathBuf {
    security::logs_dir(base).join("watchdog.log")
}

pub fn integrity_key_file(base: &Path) -> PathBuf {
    security::logs_dir(base).join("task-integrity.key")
}

pub fn log_wd(base: &Path, msg: &str) {
    let lp = watchdog_log_file(base);
    if let Some(par) = lp.parent() {
        let _ = fs::create_dir_all(par);
    }
    if let Ok(mut fh) = OpenOptions::new().create(true).append(true).open(&lp) {
        let _ = writeln!(fh, "[{}] {msg}", security::iso_now());
    }
}

pub fn load_or_create_integrity_key(base: &Path) -> Vec<u8> {
    let _g = KEY_LOCK.lock();
    let p = integrity_key_file(base);
    if let Ok(raw) = fs::read_to_string(&p)
        && let Ok(bytes) = hex::decode(raw.trim())
        && bytes.len() >= 16
    {
        return bytes;
    }
    let key: [u8; 32] = rand::random();
    if let Some(par) = p.parent() {
        let _ = fs::create_dir_all(par);
    }
    let _ = fs::write(&p, format!("{}\n", hex::encode(key)));
    let _ = platform::restrict_file_permissions(&p);
    key.to_vec()
}

pub fn invalidate_integrity_key(base: &Path) {
    let _g = KEY_LOCK.lock();
    let _ = fs::remove_file(integrity_key_file(base));
}

pub fn rotate_integrity_key(base: &Path) -> Vec<u8> {
    invalidate_integrity_key(base);
    load_or_create_integrity_key(base)
}

fn task_hmac_payload(task: &Value) -> String {
    let get = |k: &str| task.get(k).and_then(|v| v.as_str()).unwrap_or("");
    let iv = task.get("interval_minutes").and_then(|v| v.as_i64()).unwrap_or(0);
    format!(
        "{}|{}|{}|{}|{}|{iv}|{}",
        get("id"),
        get("name"),
        get("command"),
        get("cwd"),
        get("schedule_type"),
        get("daily_time")
    )
}

pub fn compute_task_hmac(base: &Path, task: &Value) -> String {
    let key = load_or_create_integrity_key(base);
    let payload = task_hmac_payload(task);
    hex::encode(security::hmac_sha256(&key, payload.as_bytes()))
}

pub fn verify_task_hmac(base: &Path, task: &Value) -> bool {
    let stored = task.get("hmac").and_then(|v| v.as_str()).unwrap_or("");
    if stored.is_empty() {
        return false;
    }
    let expected = compute_task_hmac(base, task);
    security::constant_time_eq(stored, &expected)
}

pub fn sync_runtime_from_config(base: &Path, cfg_val: &Value) {
    let rt = json!({
        "server_name": config::get_node_name(cfg_val),
        "server_port": config::get_i64(cfg_val, "server.port", 8767),
        "admin_port": config::get_i64(cfg_val, "admin.port", 8768),
        "admin_enabled": config::get_bool(cfg_val, "admin.enabled", true),
        "tunnel_mode": config::get_str(cfg_val, "tunnel.mode", "tailscale"),
        "target_port": config::get_i64(cfg_val, "tunnel.target_port", 8767),
        "expose": config::get_str(cfg_val, "tunnel.expose", "private"),
        "https_port": config::get_i64(cfg_val, "tunnel.https_port", 443),
        "force_overwrite": config::get_bool(cfg_val, "tunnel.force_overwrite", false),
        "updated_at": security::iso_now(),
    });
    let _ = security::write_json_atomic(&runtime_file(base), &rt);
}

pub fn read_state(base: &Path) -> Value {
    security::read_json_retry(&state_file(base), json!({}))
}

pub fn write_state(base: &Path, state: &Value) {
    let _ = security::write_json_atomic(&state_file(base), state);
}

pub fn read_heartbeat(base: &Path) -> Value {
    security::read_json_retry(&heartbeat_file(base), json!({}))
}

pub fn port_alive(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(500),
    )
    .is_ok()
}

pub async fn http_health_alive(port: u16, timeout_ms: u64) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms))
        .build()
    else {
        return false;
    };
    client
        .get(format!("http://127.0.0.1:{port}/health"))
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

pub fn graceful_stop_process(base: &Path, pid: u32, wait_secs: u64) -> bool {
    if pid == 0 || !platform::pid_exists(pid) {
        return false;
    }
    let logs = security::logs_dir(base);
    let _ = fs::create_dir_all(&logs);
    let sentinel = logs.join(format!(".graceful-stop-{pid}"));
    let _ = fs::write(&sentinel, "stop\n");
    let deadline = Instant::now() + Duration::from_secs(wait_secs.max(1));
    while Instant::now() < deadline {
        if !platform::pid_exists(pid) {
            let _ = fs::remove_file(&sentinel);
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = fs::remove_file(&sentinel);
    let (ok, _) = platform::terminate_pid(pid, false);
    std::thread::sleep(Duration::from_millis(500));
    if platform::pid_exists(pid) {
        let _ = platform::terminate_pid(pid, true);
    }
    ok
}

pub fn execute_task_with_security(
    base: &Path,
    task_spec: &Value,
    skip_hmac: bool,
) -> Result<(i32, String)> {
    let cfg_val = config::load_from(base, false);
    if config::get_str(&cfg_val, "security.active_profile", "") == "read_only" {
        bail!("Manual and scheduled command execution is blocked in read_only profile.");
    }
    if !skip_hmac && !verify_task_hmac(base, task_spec) {
        bail!("Task HMAC integrity verification failed (task may have been tampered with or TOTP rotated).");
    }
    let cmd = task_spec
        .get("command")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if cmd.is_empty() {
        bail!("Task command is empty.");
    }
    let (ok_cmd, cmd_err) = security::check_command(base, cmd, &cfg_val);
    if !ok_cmd {
        bail!("{cmd_err}");
    }
    let mut args = serde_json::Map::new();
    args.insert("command".to_string(), json!(cmd));
    if let Some(cwd) = task_spec.get("cwd").and_then(|v| v.as_str())
        && !cwd.trim().is_empty()
    {
        args.insert("cwd".to_string(), json!(cwd));
    }
    let (ok_scope, scope_err) = security::check_access_scope("run_command", &mut args, &cfg_val);
    if !ok_scope {
        bail!("{scope_err}");
    }
    let shell = task_spec
        .get("shell")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| platform::default_shell());
    if let Some(bt) = platform::detect_powershell_backtick_risk(cmd, shell) {
        bail!("{bt}");
    }
    let eff_cwd = args
        .get("cwd")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| base.to_path_buf());
    let argv = platform::build_shell_argv(cmd, shell);
    let out = Command::new(&argv[0])
        .args(&argv[1..])
        .current_dir(&eff_cwd)
        .env_clear()
        .envs(platform::filter_subprocess_env(None))
        .stdin(Stdio::null())
        .output()?;
    let ec = out.status.code().unwrap_or(-1);
    let mut txt = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr);
    if !err.trim().is_empty() {
        if !txt.is_empty() {
            txt.push('\n');
        }
        txt.push_str(err.trim());
    }
    Ok((ec, security::sanitize_output(base, &txt)))
}

pub fn run_maintenance(base: &Path) {
    let cfg_val = config::load_from(base, false);
    // Rotate actions.log if oversized
    let max_bytes = config::get_i64(&cfg_val, "logging.audit_max_bytes", 10_485_760).max(65_536) as u64;
    let alog = security::action_log_path(base);
    if let Ok(meta) = fs::metadata(&alog)
        && meta.len() > max_bytes
    {
        let bak = security::logs_dir(base).join("actions.log.1");
        let _ = fs::rename(&alog, &bak);
        log_wd(base, &format!("rotated actions.log ({} bytes)", meta.len()));
    }
    // Prune screenshots gallery beyond shots_max_files
    let max_shots = config::get_i64(&cfg_val, "features.shots_max_files", 50).max(5) as usize;
    let shots_dir = base.join("shots");
    if shots_dir.is_dir()
        && let Ok(rd) = fs::read_dir(&shots_dir)
    {
        let mut files: Vec<_> = rd
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.is_file() {
                    let m = e.metadata().ok()?.modified().ok()?;
                    Some((m, p))
                } else {
                    None
                }
            })
            .collect();
        if files.len() > max_shots {
            files.sort_by_key(|(m, _)| *m);
            let remove_n = files.len() - max_shots;
            for (_, p) in files.into_iter().take(remove_n) {
                let _ = fs::remove_file(p);
            }
        }
    }
}

pub fn run_due_scheduled_tasks(base: &Path) {
    let cfg_val = config::load_from(base, false);
    if !config::get_bool(&cfg_val, "features.scheduled_tasks", true) {
        return;
    }
    let tp = tasks_file(base);
    let mut tasks = security::read_json_retry(&tp, json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    if tasks.is_empty() {
        return;
    }
    let now_ts = security::now_secs() as i64;
    let now_hm = Zoned::now().strftime("%H:%M").to_string();
    let today_str = Zoned::now().strftime("%Y-%m-%d").to_string();
    let mut changed = false;

    for task in &mut tasks {
        if !task.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true) {
            continue;
        }
        let stype = task
            .get("schedule_type")
            .and_then(|v| v.as_str())
            .unwrap_or("interval");
        let last_ts = task.get("last_run_ts").and_then(|v| v.as_i64()).unwrap_or(0);
        let due = if stype == "daily" {
            let dt = task
                .get("daily_time")
                .and_then(|v| v.as_str())
                .unwrap_or("09:00");
            let last_at = task
                .get("last_run_at")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            now_hm == dt && !last_at.starts_with(&today_str)
        } else {
            let iv_min = task
                .get("interval_minutes")
                .and_then(|v| v.as_i64())
                .unwrap_or(60)
                .max(1);
            now_ts - last_ts >= iv_min * 60
        };
        if !due {
            continue;
        }
        let name = task
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("task")
            .to_string();
        let (ec, output) = match execute_task_with_security(base, task, false) {
            Ok(x) => x,
            Err(e) => (-1, format!("BLOCKED/ERROR: {e}")),
        };
        task["last_run_ts"] = json!(now_ts);
        task["last_run_at"] = json!(security::iso_now());
        task["last_exit_code"] = json!(ec);
        task["last_output"] = json!(output.chars().take(4000).collect::<String>());
        log_wd(base, &format!("scheduled task '{name}' finished exit_code={ec}"));
        changed = true;
    }

    if changed {
        let _ = security::write_json_atomic(&tp, &Value::Array(tasks));
    }
}

fn spawn_subcommand(base: &Path, sub: &str, extra_args: &[String], out_log: &str, err_log: &str) -> Result<Child> {
    let exe = std::env::current_exe()?;
    let logs = security::logs_dir(base);
    fs::create_dir_all(&logs)?;
    let out_fh = OpenOptions::new()
        .create(true)
        .append(true)
        .open(logs.join(out_log))?;
    let err_fh = OpenOptions::new()
        .create(true)
        .append(true)
        .open(logs.join(err_log))?;
    let mut cmd = Command::new(exe);
    cmd.arg(sub)
        .args(extra_args)
        .current_dir(base)
        .env("GPA_BASE_DIR", base)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_fh))
        .stderr(Stdio::from(err_fh));
    Ok(cmd.spawn()?)
}

pub fn request_stop() {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

pub async fn run_watchdog(base: PathBuf) -> Result<()> {
    STOP_REQUESTED.store(false, Ordering::SeqCst);
    let logs = security::logs_dir(&base);
    fs::create_dir_all(&logs)?;
    let _ = fs::write(logs.join("watchdog.pid"), std::process::id().to_string());
    log_wd(&base, &format!("watchdog started pid={}", std::process::id()));

    let mut server_child: Option<Child> = None;
    let mut admin_child: Option<Child> = None;
    let mut health_fails = 0usize;
    let mut server_started_at = Instant::now();
    let mut last_maint = Instant::now();

    loop {
        if STOP_REQUESTED.load(Ordering::SeqCst) || logs.join(".watchdog-stop").exists() {
            let _ = fs::remove_file(logs.join(".watchdog-stop"));
            break;
        }
        let cfg_val = config::load_from(&base, false);
        sync_runtime_from_config(&base, &cfg_val);
        let server_port = config::get_i64(&cfg_val, "server.port", 8767) as u16;
        let admin_port = config::get_i64(&cfg_val, "admin.port", 8768) as u16;
        let admin_enabled = config::get_bool(&cfg_val, "admin.enabled", true);
        let tunnel_mode = config::get_str(&cfg_val, "tunnel.mode", "tailscale");

        // Supervise MCP server
        let server_running = server_child
            .as_mut()
            .map(|c| c.try_wait().ok().flatten().is_none())
            .unwrap_or(false)
            || port_alive(server_port);
        if !server_running {
            if let Ok(ch) = spawn_subcommand(
                &base,
                "server",
                &["--port".to_string(), server_port.to_string()],
                "server.out.log",
                "server.err.log",
            ) {
                log_wd(&base, &format!("spawned MCP server pid={}", ch.id()));
                server_child = Some(ch);
                server_started_at = Instant::now();
                health_fails = 0;
            }
        } else if server_started_at.elapsed() > Duration::from_secs(20) {
            if http_health_alive(server_port, 2500).await {
                health_fails = 0;
            } else {
                health_fails += 1;
                if health_fails >= 6 {
                    log_wd(&base, "MCP server failed 6 health checks — restarting");
                    if let Some(mut c) = server_child.take() {
                        graceful_stop_process(&base, c.id(), 5);
                        let _ = c.wait();
                    }
                    health_fails = 0;
                }
            }
        }

        // Supervise Admin server
        if admin_enabled {
            let admin_running = admin_child
                .as_mut()
                .map(|c| c.try_wait().ok().flatten().is_none())
                .unwrap_or(false)
                || port_alive(admin_port);
            if !admin_running
                && let Ok(ch) = spawn_subcommand(
                    &base,
                    "admin",
                    &["--port".to_string(), admin_port.to_string()],
                    "admin.out.log",
                    "admin.err.log",
                )
            {
                log_wd(&base, &format!("spawned Admin server pid={}", ch.id()));
                admin_child = Some(ch);
            }
        }

        // Write heartbeat & state
        let srv_pid = server_child.as_ref().map(|c| c.id());
        let adm_pid = admin_child.as_ref().map(|c| c.id());
        let ts_status = if tunnel_mode == "tailscale" {
            tailscale::get_live_status(&base)
        } else {
            json!({ "mode": tunnel_mode, "available": false })
        };
        let hb = json!({
            "ts": security::now_secs(),
            "iso": security::iso_now(),
            "watchdog_pid": std::process::id(),
            "server_pid": srv_pid,
            "server_alive": port_alive(server_port),
            "admin_pid": adm_pid,
            "admin_alive": port_alive(admin_port),
            "tunnel_mode": tunnel_mode,
            "active_jobs": supervisor::get_supervisor(&base).active_count(),
        });
        let _ = security::write_json_atomic(&heartbeat_file(&base), &hb);
        write_state(
            &base,
            &json!({
                "server_pid": srv_pid,
                "admin_pid": adm_pid,
                "tunnel": ts_status,
                "updated_at": security::iso_now(),
            }),
        );

        run_due_scheduled_tasks(&base);
        if last_maint.elapsed() > Duration::from_secs(60) {
            run_maintenance(&base);
            last_maint = Instant::now();
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            _ = tokio::signal::ctrl_c() => break,
        }
    }

    if let Some(mut c) = server_child.take() {
        graceful_stop_process(&base, c.id(), 5);
        let _ = c.wait();
    }
    if let Some(mut c) = admin_child.take() {
        let _ = platform::terminate_pid(c.id(), false);
        let _ = c.wait();
    }
    let _ = fs::remove_file(logs.join("watchdog.pid"));
    log_wd(&base, "watchdog stopped cleanly");
    Ok(())
}

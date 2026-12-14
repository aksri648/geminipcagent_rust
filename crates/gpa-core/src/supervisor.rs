use crate::config;
use crate::platform;
use crate::security;
use anyhow::{Result, bail};
use jiff::Zoned;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::Notify;

const MAX_MEM_TAIL_CHARS: usize = 65_536;
const READ_CHUNK_SIZE: usize = 8_192;

pub fn tail_log_file(log_path: &Path, tail_lines: usize, max_read_bytes: usize) -> String {
    let lines_n = tail_lines.clamp(1, 2000);
    let max_b = max_read_bytes.clamp(1024, 1_048_576);
    let Ok(mut fh) = File::open(log_path) else {
        return String::new();
    };
    let len = fh.metadata().map(|m| m.len()).unwrap_or(0);
    if len == 0 {
        return String::new();
    }
    let start = len.saturating_sub(max_b as u64);
    let _ = fh.seek(SeekFrom::Start(start));
    let mut buf = Vec::new();
    let _ = fh.read_to_end(&mut buf);
    let txt = String::from_utf8_lossy(&buf);
    let all: Vec<&str> = txt.lines().collect();
    let skip = all.len().saturating_sub(lines_n);
    all[skip..].join("\n")
}

fn append_tail(buf: &mut String, chunk: &str, max_chars: usize) {
    buf.push_str(chunk);
    if buf.len() > max_chars {
        let drop_idx = buf.len() - max_chars;
        // Advance to UTF-8 boundary
        let mut idx = drop_idx;
        while idx < buf.len() && !buf.is_char_boundary(idx) {
            idx += 1;
        }
        buf.drain(0..idx);
    }
}

pub struct ManagedJob {
    pub id: String,
    pub label: String,
    pub shell: String,
    pub command: String,
    pub cwd: String,
    pub status: String, // queued | running | completed | failed | timeout | cancelled | orphaned
    pub pid: Option<u32>,
    pub exit_code: Option<i32>,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub log_file: PathBuf,
    pub tail: String,
    pub stdout_buf: String,
    pub stderr_buf: String,
    pub started_instant: Instant,
    pub elapsed_sec: f64,
    pub cancel_requested: bool,
    pub done_notify: Arc<Notify>,
}

impl ManagedJob {
    fn to_meta(&self) -> Value {
        json!({
            "id": self.id,
            "label": self.label,
            "shell": self.shell,
            "command": self.command.chars().take(400).collect::<String>(),
            "cwd": self.cwd,
            "status": self.status,
            "pid": self.pid,
            "exit_code": self.exit_code,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "log_file": self.log_file.to_string_lossy().into_owned(),
            "elapsed_sec": (self.elapsed_sec * 100.0).round() / 100.0,
        })
    }
}

pub struct ProcessSupervisor {
    base_dir: PathBuf,
    jobs: Arc<Mutex<HashMap<String, Arc<Mutex<ManagedJob>>>>>,
    order: Arc<Mutex<Vec<String>>>,
}

static DEFAULT_SUP: LazyLock<Mutex<Option<(PathBuf, Arc<ProcessSupervisor>)>>> =
    LazyLock::new(|| Mutex::new(None));

pub fn get_supervisor(base_dir: &Path) -> Arc<ProcessSupervisor> {
    let mut guard = DEFAULT_SUP.lock();
    if let Some((b, sup)) = guard.as_ref()
        && b == base_dir
    {
        return sup.clone();
    }
    let sup = Arc::new(ProcessSupervisor::new(base_dir.to_path_buf()));
    *guard = Some((base_dir.to_path_buf(), sup.clone()));
    sup
}

impl ProcessSupervisor {
    pub fn new(base_dir: PathBuf) -> Self {
        let sup = Self {
            base_dir,
            jobs: Arc::new(Mutex::new(HashMap::new())),
            order: Arc::new(Mutex::new(Vec::new())),
        };
        sup.reconcile_orphans();
        sup
    }

    fn jobs_file(&self) -> PathBuf {
        security::logs_dir(&self.base_dir).join("jobs.json")
    }

    fn save_jobs(&self) {
        let jobs_guard = self.jobs.lock();
        let order_guard = self.order.lock();
        let mut arr = Vec::new();
        for id in order_guard.iter() {
            if let Some(j) = jobs_guard.get(id) {
                arr.push(j.lock().to_meta());
            }
        }
        let mut trimmed = arr;
        if trimmed.len() > 200 {
            let drop_n = trimmed.len() - 200;
            trimmed.drain(0..drop_n);
        }
        let _ = security::write_json_atomic(&self.jobs_file(), &Value::Array(trimmed));
    }

    pub fn reconcile_orphans(&self) {
        let raw = security::read_json_retry(&self.jobs_file(), json!([]));
        let Some(arr) = raw.as_array() else {
            return;
        };
        let mut changed = false;
        let mut jobs = self.jobs.lock();
        let mut order = self.order.lock();
        for item in arr {
            let Some(id) = item.get("id").and_then(|v| v.as_str()) else {
                continue;
            };
            let mut status = item
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("completed")
                .to_string();
            let pid = item.get("pid").and_then(|v| v.as_u64()).map(|n| n as u32);
            if matches!(status.as_str(), "queued" | "running") {
                if let Some(p) = pid
                    && platform::pid_exists(p)
                {
                    status = "running".to_string();
                } else {
                    status = "orphaned".to_string();
                    changed = true;
                }
            }
            let log_file = item
                .get("log_file")
                .and_then(|v| v.as_str())
                .map(PathBuf::from)
                .unwrap_or_else(|| security::logs_dir(&self.base_dir).join(format!("job_{id}.log")));
            let job = ManagedJob {
                id: id.to_string(),
                label: item
                    .get("label")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                shell: item
                    .get("shell")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                command: item
                    .get("command")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                cwd: item
                    .get("cwd")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                status,
                pid,
                exit_code: item
                    .get("exit_code")
                    .and_then(|v| v.as_i64())
                    .map(|n| n as i32),
                started_at: item
                    .get("started_at")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                finished_at: item
                    .get("finished_at")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                log_file,
                tail: String::new(),
                stdout_buf: String::new(),
                stderr_buf: String::new(),
                started_instant: Instant::now(),
                elapsed_sec: item
                    .get("elapsed_sec")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0),
                cancel_requested: false,
                done_notify: Arc::new(Notify::new()),
            };
            if !jobs.contains_key(id) {
                order.push(id.to_string());
            }
            jobs.insert(id.to_string(), Arc::new(Mutex::new(job)));
        }
        drop(jobs);
        drop(order);
        if changed {
            self.save_jobs();
        }
    }

    pub fn active_count(&self) -> usize {
        self.jobs
            .lock()
            .values()
            .filter(|j| matches!(j.lock().status.as_str(), "queued" | "running"))
            .count()
    }

    pub fn start_job(
        &self,
        command: &str,
        shell: &str,
        cwd: Option<&str>,
        label: &str,
        hard_timeout_sec: u64,
        check_security: bool,
    ) -> Result<Value> {
        let cfg_val = config::load_from(&self.base_dir, false);
        let eff_shell = if shell.trim().is_empty() {
            platform::default_shell().to_string()
        } else {
            shell.trim().to_ascii_lowercase()
        };
        if check_security {
            let (ok, reason) = security::check_command(&self.base_dir, command, &cfg_val);
            if !ok {
                bail!("{reason}");
            }
            if let Some(bt_warn) = platform::detect_powershell_backtick_risk(command, &eff_shell) {
                bail!("{bt_warn}");
            }
        }

        let max_jobs = config::get_i64(&cfg_val, "server.max_concurrent_jobs", 8).clamp(1, 64) as usize;
        if self.active_count() >= max_jobs {
            bail!("Maximum concurrent jobs reached ({max_jobs}). Stop an existing job first.");
        }
        let max_log_bytes =
            config::get_i64(&cfg_val, "server.max_job_log_bytes", 5_242_880).clamp(65_536, 52_428_800) as usize;

        let nonce: [u8; 3] = rand::random();
        let stamp = Zoned::now().strftime("%Y%m%d_%H%M%S").to_string();
        let job_id = format!("job_{stamp}_{}", hex::encode(nonce));
        let log_dir = security::logs_dir(&self.base_dir);
        fs::create_dir_all(&log_dir)?;
        let log_file = log_dir.join(format!("{job_id}.log"));
        let _ = File::create(&log_file);

        let cwd_str = cwd
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| self.base_dir.to_string_lossy().into_owned());
        let lbl = if label.trim().is_empty() {
            command.chars().take(60).collect::<String>()
        } else {
            label.trim().to_string()
        };

        let argv = platform::build_shell_argv(command, &eff_shell);
        if argv.is_empty() {
            bail!("Empty shell argv");
        }

        let done_notify = Arc::new(Notify::new());
        let job_arc = Arc::new(Mutex::new(ManagedJob {
            id: job_id.clone(),
            label: lbl,
            shell: eff_shell.clone(),
            command: command.to_string(),
            cwd: cwd_str.clone(),
            status: "running".to_string(),
            pid: None,
            exit_code: None,
            started_at: security::iso_now(),
            finished_at: None,
            log_file: log_file.clone(),
            tail: String::new(),
            stdout_buf: String::new(),
            stderr_buf: String::new(),
            started_instant: Instant::now(),
            elapsed_sec: 0.0,
            cancel_requested: false,
            done_notify: done_notify.clone(),
        }));

        {
            self.jobs.lock().insert(job_id.clone(), job_arc.clone());
            self.order.lock().push(job_id.clone());
        }

        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .current_dir(&cwd_str)
            .env_clear()
            .envs(platform::filter_subprocess_env(None))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        {
            // Put child in its own process group so killpg terminates the whole tree cleanly.
            unsafe {
                cmd.pre_exec(|| {
                    libc::setpgid(0, 0);
                    Ok(())
                });
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                {
                    let mut j = job_arc.lock();
                    j.status = "failed".to_string();
                    j.finished_at = Some(security::iso_now());
                    j.stderr_buf = format!("spawn error: {e}");
                    j.tail = j.stderr_buf.clone();
                }
                self.save_jobs();
                done_notify.notify_waiters();
                bail!("Failed to spawn process: {e}");
            }
        };

        let child_pid = child.id();
        job_arc.lock().pid = child_pid;
        self.save_jobs();

        security::audit_log(
            &self.base_dir,
            "job_started",
            &format!("id={job_id} shell={eff_shell} pid={child_pid:?} cmd={:?}", command.chars().take(120).collect::<String>()),
        );

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let base_for_task = self.base_dir.clone();
        let jobs_ref = self.jobs.clone();
        let order_ref = self.order.clone();
        let log_file_clone = log_file.clone();
        let jobs_file_path = self.jobs_file();
        let job_for_task = job_arc.clone();

        tokio::spawn(async move {
            let log_writer = Arc::new(Mutex::new((
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&log_file_clone)
                    .ok(),
                0usize,
            )));

            let read_stream = |mut stream: Option<Box<dyn tokio::io::AsyncRead + Unpin + Send>>,
                               is_err: bool,
                               job_c: Arc<Mutex<ManagedJob>>,
                               lw: Arc<Mutex<(Option<File>, usize)>>,
                               base_c: PathBuf| async move {
                let Some(ref mut reader) = stream else {
                    return;
                };
                let mut buf = [0u8; READ_CHUNK_SIZE];
                loop {
                    match reader.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            let raw_txt = String::from_utf8_lossy(&buf[..n]).into_owned();
                            let sanitized = security::sanitize_output(&base_c, &raw_txt);
                            {
                                let mut j = job_c.lock();
                                append_tail(&mut j.tail, &sanitized, MAX_MEM_TAIL_CHARS);
                                if is_err {
                                    append_tail(&mut j.stderr_buf, &sanitized, MAX_MEM_TAIL_CHARS);
                                } else {
                                    append_tail(&mut j.stdout_buf, &sanitized, MAX_MEM_TAIL_CHARS);
                                }
                            }
                            let mut w = lw.lock();
                            let written_so_far = w.1;
                            if written_so_far < max_log_bytes
                                && let Some(ref mut fh) = w.0
                            {
                                let bytes = sanitized.as_bytes();
                                let allow = bytes.len().min(max_log_bytes - written_so_far);
                                let _ = fh.write_all(&bytes[..allow]);
                                let _ = fh.flush();
                                w.1 += allow;
                            }
                        }
                        Err(_) => break,
                    }
                }
            };

            let s1 = stdout.map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Unpin + Send>);
            let s2 = stderr.map(|s| Box::new(s) as Box<dyn tokio::io::AsyncRead + Unpin + Send>);
            let t_out = tokio::spawn(read_stream(
                s1,
                false,
                job_for_task.clone(),
                log_writer.clone(),
                base_for_task.clone(),
            ));
            let t_err = tokio::spawn(read_stream(
                s2,
                true,
                job_for_task.clone(),
                log_writer.clone(),
                base_for_task.clone(),
            ));

            let hard_dur = Duration::from_secs(hard_timeout_sec.clamp(1, 3600));
            let wait_res = tokio::time::timeout(hard_dur, child.wait()).await;
            let (final_status, exit_code) = match wait_res {
                Ok(Ok(st)) => {
                    let cancelled = job_for_task.lock().cancel_requested;
                    if cancelled {
                        ("cancelled".to_string(), st.code())
                    } else if st.success() {
                        ("completed".to_string(), st.code())
                    } else {
                        ("failed".to_string(), st.code())
                    }
                }
                Ok(Err(_)) => ("failed".to_string(), None),
                Err(_) => {
                    if let Some(pid) = child_pid {
                        let _ = platform::terminate_pid(pid, true);
                    }
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    ("timeout".to_string(), None)
                }
            };

            let _ = tokio::time::timeout(Duration::from_secs(2), t_out).await;
            let _ = tokio::time::timeout(Duration::from_secs(2), t_err).await;

            {
                let mut j = job_for_task.lock();
                j.elapsed_sec = j.started_instant.elapsed().as_secs_f64();
                j.status = final_status;
                j.exit_code = exit_code;
                j.finished_at = Some(security::iso_now());
            }

            // Persist jobs.json
            let arr: Vec<Value> = {
                let jg = jobs_ref.lock();
                let og = order_ref.lock();
                og.iter()
                    .filter_map(|id| jg.get(id).map(|j| j.lock().to_meta()))
                    .collect()
            };
            let _ = security::write_json_atomic(&jobs_file_path, &Value::Array(arr));
            done_notify.notify_waiters();
        });

        Ok(job_arc.lock().to_meta())
    }

    pub async fn wait_job_async(&self, job_id: &str, timeout: Duration) -> Option<Value> {
        let job_arc = self.jobs.lock().get(job_id).cloned()?;
        let notify = job_arc.lock().done_notify.clone();
        let is_done = |j: &Arc<Mutex<ManagedJob>>| {
            !matches!(j.lock().status.as_str(), "queued" | "running")
        };
        if !is_done(&job_arc) {
            let _ = tokio::time::timeout(timeout, async {
                loop {
                    let fut = notify.notified();
                    if is_done(&job_arc) {
                        break;
                    }
                    tokio::select! {
                        _ = fut => {}
                        _ = tokio::time::sleep(Duration::from_millis(150)) => {}
                    }
                }
            })
            .await;
        }
        let j = job_arc.lock();
        let mut meta = j.to_meta();
        meta["stdout"] = json!(j.stdout_buf);
        meta["stderr"] = json!(j.stderr_buf);
        meta["tail"] = json!(j.tail);
        if matches!(j.status.as_str(), "queued" | "running") {
            meta["elapsed_sec"] = json!((j.started_instant.elapsed().as_secs_f64() * 100.0).round() / 100.0);
        }
        Some(meta)
    }

    pub fn cancel_job(&self, job_id: &str) -> Result<String> {
        let Some(job_arc) = self.jobs.lock().get(job_id).cloned() else {
            bail!("job not found: {job_id}");
        };
        let pid = {
            let mut j = job_arc.lock();
            j.cancel_requested = true;
            j.pid
        };
        if let Some(p) = pid
            && platform::pid_exists(p)
        {
            let _ = platform::terminate_pid(p, false);
            std::thread::sleep(Duration::from_millis(300));
            if platform::pid_exists(p) {
                let _ = platform::terminate_pid(p, true);
            }
        }
        {
            let mut j = job_arc.lock();
            if matches!(j.status.as_str(), "queued" | "running") {
                j.status = "cancelled".to_string();
                j.finished_at = Some(security::iso_now());
            }
        }
        self.save_jobs();
        security::audit_log(&self.base_dir, "job_cancelled", &format!("id={job_id}"));
        Ok(format!("cancelled job {job_id}"))
    }

    pub fn list_jobs(&self, limit: usize) -> Vec<Value> {
        let jg = self.jobs.lock();
        let og = self.order.lock();
        og.iter()
            .rev()
            .take(limit)
            .filter_map(|id| jg.get(id).map(|j| j.lock().to_meta()))
            .collect()
    }

    pub fn get_job_detail(&self, job_id: &str, tail_lines: usize) -> Option<Value> {
        let job_arc = self.jobs.lock().get(job_id).cloned()?;
        let j = job_arc.lock();
        let mut meta = j.to_meta();
        let raw_tail = if j.log_file.is_file() {
            tail_log_file(&j.log_file, tail_lines, 131_072)
        } else {
            j.tail.clone()
        };
        meta["output_tail"] = json!(security::sanitize_output(&self.base_dir, &raw_tail));
        Some(meta)
    }
}

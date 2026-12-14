use crate::supervisor;
use anyhow::Result;
use std::path::Path;

pub fn start_job(
    base: &Path,
    command: &str,
    shell: &str,
    cwd: Option<&str>,
    label: &str,
    timeout: u64,
) -> Result<String> {
    let sup = supervisor::get_supervisor(base);
    let meta = sup.start_job(command, shell, cwd, label, timeout.clamp(5, 3600), true)?;
    let id = meta.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let status = meta.get("status").and_then(|v| v.as_str()).unwrap_or("");
    let log_file = meta.get("log_file").and_then(|v| v.as_str()).unwrap_or("");
    Ok(format!("OK: started {id} (status={status})\nlog: {log_file}"))
}

pub fn get_job_output(base: &Path, job_id: &str, tail_lines: usize) -> String {
    let sup = supervisor::get_supervisor(base);
    let lines = tail_lines.clamp(1, 500);
    let Some(detail) = sup.get_job_detail(job_id, lines) else {
        return format!("ERROR: job not found: {job_id}");
    };
    let status = detail.get("status").and_then(|v| v.as_str()).unwrap_or("");
    let ec = detail
        .get("exit_code")
        .map(|v| v.to_string())
        .unwrap_or_else(|| "null".to_string());
    let started = detail
        .get("started_at")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let finished = detail
        .get("finished_at")
        .and_then(|v| v.as_str())
        .unwrap_or("-");
    let tail = detail
        .get("output_tail")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    format!(
        "job: {job_id} status: {status} exit_code: {ec}\nstarted: {started} finished: {finished}\n--- output (last {lines} lines) ---\n{tail}"
    )
}

pub fn list_jobs(base: &Path) -> String {
    let sup = supervisor::get_supervisor(base);
    let items = sup.list_jobs(30);
    if items.is_empty() {
        return "No background jobs recorded.".to_string();
    }
    items
        .iter()
        .map(|j| {
            let id = j.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let st = j.get("status").and_then(|v| v.as_str()).unwrap_or("");
            let pid = j
                .get("pid")
                .and_then(|v| v.as_u64())
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".to_string());
            let lbl = j.get("label").and_then(|v| v.as_str()).unwrap_or("");
            format!("{id}  [{st}]  pid={pid}  {lbl}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn stop_job(base: &Path, job_id: &str) -> Result<String> {
    let sup = supervisor::get_supervisor(base);
    let msg = sup.cancel_job(job_id)?;
    Ok(format!("OK: {msg}"))
}

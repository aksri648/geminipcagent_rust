use crate::platform;
use crate::security;
use anyhow::Result;
use std::path::Path;
use std::time::{Duration, Instant};

pub async fn wait_for_window(title_filter: &str, timeout_sec: u64) -> String {
    let filt = title_filter.trim().to_ascii_lowercase();
    let deadline = Instant::now() + Duration::from_secs(timeout_sec.clamp(1, 120));
    while Instant::now() < deadline {
        if let Some(w) = platform::list_windows()
            .into_iter()
            .find(|w| w.title.to_ascii_lowercase().contains(&filt))
        {
            return format!(
                "OK: window appeared: '{}' (pos={},{} size={}x{})",
                w.title, w.left, w.top, w.width, w.height
            );
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    format!(
        "TIMEOUT: no window matching '{title_filter}' appeared within {}s",
        timeout_sec.clamp(1, 120)
    )
}

pub async fn sleep_seconds(seconds: f64) -> String {
    let s = seconds.clamp(0.1, 30.0);
    tokio::time::sleep(Duration::from_secs_f64(s)).await;
    format!("OK: slept {s:.2}s")
}

pub fn resize_move_window(
    base: &Path,
    title_filter: &str,
    x: Option<i32>,
    y: Option<i32>,
    width: Option<i32>,
    height: Option<i32>,
) -> Result<String> {
    let msg = platform::resize_move_window(title_filter, x, y, width, height)?;
    security::audit_log(base, "resize_move_window", &msg);
    Ok(format!("OK: {msg}"))
}

pub fn set_window_state(base: &Path, title_filter: &str, state: &str) -> Result<String> {
    let st = state.trim().to_ascii_lowercase();
    let msg = match st.as_str() {
        "snap_left" | "snap_right" => {
            let (sw, sh, _, _) = platform::get_screen_size_and_cursor()?;
            let half = (sw / 2) as i32;
            let hh = (sh as i32 - 40).max(200);
            let x = if st == "snap_left" { 0 } else { half };
            platform::resize_move_window(title_filter, Some(x), Some(0), Some(half), Some(hh))?
        }
        "minimize" | "maximize" | "restore" => platform::set_window_state(title_filter, &st)?,
        other => anyhow::bail!("Invalid window state: {other}"),
    };
    security::audit_log(base, "set_window_state", &msg);
    Ok(format!("OK: {msg}"))
}

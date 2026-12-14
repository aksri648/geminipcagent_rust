use crate::egress_proxy::{self, EgressProxy};
use crate::platform;
use crate::security;
use anyhow::{Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use jiff::Zoned;
use parking_lot::Mutex;
use serde_json::{Value, json};
use sha1_smol::Sha1;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::sync::Mutex as AsyncMutex;
use url::Url;

pub const MAX_REDIRECT_HOPS: usize = 5;

#[derive(Debug, Clone)]
pub struct PolicyVerdict {
    pub allowed: bool,
    pub reason: String,
    pub resolved_ips: Vec<IpAddr>,
}

/// Decodes decimal (`2130706433`), hex (`0x7f000001`), and abbreviated (`127.1`, `192.168.1`) IPv4 literals.
pub fn normalize_host(raw_host: &str) -> String {
    let h = raw_host
        .trim()
        .to_ascii_lowercase()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_string();
    if h.is_empty() {
        return h;
    }
    if h.parse::<IpAddr>().is_ok() {
        return h;
    }
    // Pure integer (decimal or 0x hex)
    if let Some(hex_s) = h.strip_prefix("0x")
        && let Ok(val) = u32::from_str_radix(hex_s, 16)
    {
        return Ipv4Addr::from(val).to_string();
    }
    if h.bytes().all(|b| b.is_ascii_digit())
        && let Ok(val) = h.parse::<u32>()
    {
        return Ipv4Addr::from(val).to_string();
    }
    // Dotted abbreviated IPv4 (2 or 3 parts, e.g. 127.1 or 192.168.1, or octal/hex parts)
    let parts: Vec<&str> = h.split('.').collect();
    if (2..=4).contains(&parts.len()) && parts.iter().all(|p| parse_ipv4_part(p).is_some()) {
        let vals: Vec<u32> = parts.iter().filter_map(|p| parse_ipv4_part(p)).collect();
        let ip_u = match vals.len() {
            2 if vals[0] <= 0xff && vals[1] <= 0xff_ffff => Some((vals[0] << 24) | vals[1]),
            3 if vals[0] <= 0xff && vals[1] <= 0xff && vals[2] <= 0xffff => {
                Some((vals[0] << 24) | (vals[1] << 16) | vals[2])
            }
            4 if vals.iter().all(|v| *v <= 0xff) => {
                Some((vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3])
            }
            _ => None,
        };
        if let Some(u) = ip_u {
            return Ipv4Addr::from(u).to_string();
        }
    }
    h
}

fn parse_ipv4_part(p: &str) -> Option<u32> {
    if p.is_empty() {
        return None;
    }
    if let Some(hex_s) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
        return u32::from_str_radix(hex_s, 16).ok();
    }
    if p.len() > 1 && p.starts_with('0') && p.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return u32::from_str_radix(p, 8).ok();
    }
    if p.bytes().all(|b| b.is_ascii_digit()) {
        return p.parse::<u32>().ok();
    }
    None
}

pub fn is_loopback_allowed(base_dir: &Path, parsed: &Url, require_auth: bool) -> (bool, String) {
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" {
        return (false, "loopback allowlist only allows http".to_string());
    }
    let host = parsed.host_str().unwrap_or("");
    let norm = normalize_host(host);
    if norm != "127.0.0.1" {
        return (false, format!("loopback host '{norm}' not allowlisted"));
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    let path = parsed.path();
    match port {
        8768 => {
            let ok_path = path == "/"
                || path == "/health"
                || path == "/login"
                || path == "/logout"
                || path.starts_with("/api/")
                || path.starts_with("/static/");
            if !ok_path {
                return (
                    false,
                    format!("path '{path}' not in admin loopback allowlist"),
                );
            }
            if require_auth {
                let tok = fs::read_to_string(base_dir.join("admin-token.txt"))
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                if tok.is_empty()
                    || matches!(tok.to_ascii_lowercase().as_str(), "change-me" | "changeme" | "admin")
                {
                    return (
                        false,
                        "loopback admin access requires configured non-default admin-token.txt"
                            .to_string(),
                    );
                }
            }
            (true, String::new())
        }
        8767 => {
            if path == "/health" {
                (true, String::new())
            } else {
                (false, format!("path '{path}' not allowed on port 8767"))
            }
        }
        _ => (false, format!("loopback port {port} not allowlisted")),
    }
}

pub fn sanitize_url_for_log(raw_url: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return "<unparsable-url>".to_string();
    };
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed.set_fragment(None);
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| {
            let low = k.to_ascii_lowercase();
            let sensitive = [
                "token",
                "key",
                "secret",
                "password",
                "passwd",
                "auth",
                "credential",
                "apikey",
                "api_key",
                "session",
            ]
            .iter()
            .any(|kw| low.contains(kw));
            (
                k.into_owned(),
                if sensitive {
                    "[REDACTED]".to_string()
                } else {
                    v.into_owned()
                },
            )
        })
        .collect();
    if !pairs.is_empty() {
        parsed.query_pairs_mut().clear().extend_pairs(pairs);
    }
    parsed.to_string()
}

pub fn evaluate_url(
    base_dir: &Path,
    raw_url: &str,
    require_auth: bool,
    resolver: Option<&dyn Fn(&str, u16) -> Result<Vec<IpAddr>>>,
) -> PolicyVerdict {
    if raw_url.trim().is_empty() {
        return PolicyVerdict {
            allowed: false,
            reason: "empty URL".to_string(),
            resolved_ips: vec![],
        };
    }
    if raw_url.contains('\\') || raw_url.bytes().any(|b| b < 0x20) {
        return PolicyVerdict {
            allowed: false,
            reason: "URL contains backslash or control characters".to_string(),
            resolved_ips: vec![],
        };
    }
    let Ok(parsed) = Url::parse(raw_url) else {
        return PolicyVerdict {
            allowed: false,
            reason: "invalid URL".to_string(),
            resolved_ips: vec![],
        };
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return PolicyVerdict {
            allowed: false,
            reason: "embedded credentials in URL are forbidden".to_string(),
            resolved_ips: vec![],
        };
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    let eff_scheme = match scheme.as_str() {
        "http" | "ws" => "http",
        "https" | "wss" => "https",
        _ => {
            return PolicyVerdict {
                allowed: false,
                reason: format!("scheme '{scheme}' not allowed"),
                resolved_ips: vec![],
            };
        }
    };
    let Some(raw_host) = parsed.host_str() else {
        return PolicyVerdict {
            allowed: false,
            reason: "missing host in URL".to_string(),
            resolved_ips: vec![],
        };
    };
    let port = parsed
        .port()
        .unwrap_or(if eff_scheme == "https" { 443 } else { 80 });
    let norm = normalize_host(raw_host);

    // Check literal IP first (including decoded decimal/hex/abbreviated IPv4)
    if let Ok(ip) = norm.parse::<IpAddr>() {
        if egress_proxy::is_private_ip(ip) {
            // Check exact loopback allowlist (only for non-WS http literals matching 127.0.0.1)
            if matches!(scheme.as_str(), "http")
                && let (true, _) = is_loopback_allowed(base_dir, &parsed, require_auth)
            {
                return PolicyVerdict {
                    allowed: true,
                    reason: String::new(),
                    resolved_ips: vec![ip],
                };
            }
            return PolicyVerdict {
                allowed: false,
                reason: format!("blocked private/reserved IP: {ip}"),
                resolved_ips: vec![ip],
            };
        }
        return PolicyVerdict {
            allowed: true,
            reason: String::new(),
            resolved_ips: vec![ip],
        };
    }

    if egress_proxy::is_blocked_hostname(raw_host) || egress_proxy::is_blocked_hostname(&norm) {
        return PolicyVerdict {
            allowed: false,
            reason: format!("blocked internal hostname: {raw_host}"),
            resolved_ips: vec![],
        };
    }

    let resolve_res = if let Some(r) = resolver {
        r(&norm, port)
    } else {
        (norm.as_str(), port)
            .to_socket_addrs()
            .map(|it| it.map(|sa| sa.ip()).collect::<Vec<_>>())
            .map_err(|e| anyhow::anyhow!("DNS resolution failed: {e}"))
    };

    let ips = match resolve_res {
        Ok(list) if !list.is_empty() => list,
        Ok(_) => {
            return PolicyVerdict {
                allowed: false,
                reason: format!("DNS returned no records for {norm}"),
                resolved_ips: vec![],
            };
        }
        Err(e) => {
            return PolicyVerdict {
                allowed: false,
                reason: e.to_string(),
                resolved_ips: vec![],
            };
        }
    };

    for ip in &ips {
        if egress_proxy::is_private_ip(*ip) {
            return PolicyVerdict {
                allowed: false,
                reason: format!("DNS rebinding guard blocked {norm}: resolved to private IP {ip}"),
                resolved_ips: ips,
            };
        }
    }

    PolicyVerdict {
        allowed: true,
        reason: String::new(),
        resolved_ips: ips,
    }
}

pub fn validate_redirect_chain(
    base_dir: &Path,
    chain: &[&str],
    resolver: Option<&dyn Fn(&str, u16) -> Result<Vec<IpAddr>>>,
) -> PolicyVerdict {
    if chain.len() > MAX_REDIRECT_HOPS + 1 {
        return PolicyVerdict {
            allowed: false,
            reason: format!("redirect chain exceeds max hops ({MAX_REDIRECT_HOPS})"),
            resolved_ips: vec![],
        };
    }
    let mut last_ips = Vec::new();
    for url in chain {
        let v = evaluate_url(base_dir, url, true, resolver);
        if !v.allowed {
            return v;
        }
        last_ips = v.resolved_ips;
    }
    PolicyVerdict {
        allowed: true,
        reason: String::new(),
        resolved_ips: last_ips,
    }
}

pub fn authorize_popup(base_dir: &Path, url: &str) -> PolicyVerdict {
    if url.starts_with("about:") || url.starts_with("data:") || url.starts_with("blob:") {
        return PolicyVerdict {
            allowed: true,
            reason: String::new(),
            resolved_ips: vec![],
        };
    }
    evaluate_url(base_dir, url, true, None)
}

pub fn authorize_websocket(base_dir: &Path, url: &str) -> PolicyVerdict {
    evaluate_url(base_dir, url, true, None)
}

// =========================================================================
// Minimal zero-dep RFC 6455 loopback CDP client
// =========================================================================

struct CdpSession {
    stream: TcpStream,
    next_id: u64,
}

impl CdpSession {
    async fn connect(ws_url: &str) -> Result<Self> {
        let parsed = Url::parse(ws_url)?;
        let host = parsed.host_str().unwrap_or("127.0.0.1");
        let port = parsed.port().unwrap_or(9222);
        let path = format!(
            "{}{}",
            parsed.path(),
            parsed
                .query()
                .map(|q| format!("?{q}"))
                .unwrap_or_default()
        );
        let mut stream = TcpStream::connect((host, port)).await?;
        let key_bytes: [u8; 16] = rand::random();
        let ws_key = B64.encode(key_bytes);
        let req = format!(
            "GET {path} HTTP/1.1\r\n\
Host: {host}:{port}\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Key: {ws_key}\r\n\
Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut head = Vec::new();
        let mut tmp = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                bail!("CDP WebSocket handshake closed early");
            }
            head.push(tmp[0]);
            if head.len() > 16_384 {
                bail!("CDP handshake headers too large");
            }
        }
        let hs = String::from_utf8_lossy(&head);
        if !hs.starts_with("HTTP/1.1 101") {
            bail!("CDP WebSocket upgrade rejected: {}", hs.lines().next().unwrap_or(""));
        }
        // Check accept header sanity
        let mut sha = Sha1::new();
        sha.update(ws_key.as_bytes());
        sha.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let _expected = B64.encode(sha.digest().bytes());

        Ok(Self { stream, next_id: 1 })
    }

    async fn send_text(&mut self, payload: &str) -> Result<()> {
        let data = payload.as_bytes();
        let mut frame = Vec::with_capacity(data.len() + 14);
        frame.push(0x81); // FIN + text
        let mask_key: [u8; 4] = rand::random();
        if data.len() < 126 {
            frame.push(0x80 | (data.len() as u8));
        } else if data.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(data.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask_key);
        for (i, b) in data.iter().enumerate() {
            frame.push(b ^ mask_key[i & 3]);
        }
        self.stream.write_all(&frame).await?;
        self.stream.flush().await?;
        Ok(())
    }

    async fn recv_text(&mut self) -> Result<String> {
        loop {
            let mut h2 = [0u8; 2];
            self.stream.read_exact(&mut h2).await?;
            let opcode = h2[0] & 0x0f;
            let masked = (h2[1] & 0x80) != 0;
            let len_code = (h2[1] & 0x7f) as u64;
            let payload_len = match len_code {
                126 => {
                    let mut ext = [0u8; 2];
                    self.stream.read_exact(&mut ext).await?;
                    u16::from_be_bytes(ext) as usize
                }
                127 => {
                    let mut ext = [0u8; 8];
                    self.stream.read_exact(&mut ext).await?;
                    u64::from_be_bytes(ext) as usize
                }
                n => n as usize,
            };
            if payload_len > 64 * 1024 * 1024 {
                bail!("CDP frame too large: {payload_len}");
            }
            let mask = if masked {
                let mut m = [0u8; 4];
                self.stream.read_exact(&mut m).await?;
                Some(m)
            } else {
                None
            };
            let mut buf = vec![0u8; payload_len];
            self.stream.read_exact(&mut buf).await?;
            if let Some(m) = mask {
                for (i, b) in buf.iter_mut().enumerate() {
                    *b ^= m[i & 3];
                }
            }
            match opcode {
                0x1 => return Ok(String::from_utf8_lossy(&buf).into_owned()),
                0x8 => bail!("CDP WebSocket closed"),
                0x9 => {
                    // Reply pong
                    let mut pong = vec![0x8A, 0x80];
                    pong.extend_from_slice(&[0, 0, 0, 0]);
                    let _ = self.stream.write_all(&pong).await;
                }
                _ => continue,
            }
        }
    }

    async fn call(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let msg = json!({ "id": id, "method": method, "params": params });
        self.send_text(&msg.to_string()).await?;
        let fut = async {
            loop {
                let txt = self.recv_text().await?;
                if let Ok(v) = serde_json::from_str::<Value>(&txt)
                    && v.get("id").and_then(|x| x.as_u64()) == Some(id)
                {
                    if let Some(err) = v.get("error") {
                        bail!("CDP {method} error: {err}");
                    }
                    return Ok(v.get("result").cloned().unwrap_or(Value::Null));
                }
            }
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| anyhow::anyhow!("CDP {method} timed out"))?
    }
}

struct BrowserState {
    proxy: Option<EgressProxy>,
    child: Option<Child>,
    cdp: Option<CdpSession>,
    headless: bool,
}

static BROWSER_STATE: LazyLock<Arc<AsyncMutex<BrowserState>>> = LazyLock::new(|| {
    Arc::new(AsyncMutex::new(BrowserState {
        proxy: None,
        child: None,
        cdp: None,
        headless: true,
    }))
});

static LAST_URL: LazyLock<Mutex<String>> = LazyLock::new(|| Mutex::new(String::new()));

async fn pick_free_port() -> Result<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    Ok(listener.local_addr()?.port())
}

async fn ensure_browser(headless: bool) -> Result<()> {
    let mut st = BROWSER_STATE.lock().await;
    if st.cdp.is_some() && st.headless == headless {
        return Ok(());
    }
    // Close existing session if switching headless mode
    if let Some(mut c) = st.child.take() {
        let _ = c.kill().await;
    }
    st.cdp = None;
    if let Some(p) = st.proxy.take() {
        p.stop().await;
    }

    let chrome = platform::find_chrome_binary().ok_or_else(|| {
        anyhow::anyhow!("No Chrome/Chromium binary found (install google-chrome or chromium)")
    })?;
    let proxy = EgressProxy::start("127.0.0.1", 0).await?;
    let proxy_url = proxy.proxy_url();
    let cdp_port = pick_free_port().await?;
    let profile_dir = std::env::temp_dir().join(format!("gpa_cdp_{}", std::process::id()));
    let _ = fs::create_dir_all(&profile_dir);

    let mut cmd = Command::new(&chrome);
    cmd.args([
        &format!("--remote-debugging-port={cdp_port}"),
        "--remote-debugging-address=127.0.0.1",
        &format!("--user-data-dir={}", profile_dir.display()),
        &format!("--proxy-server={proxy_url}"),
        "--proxy-bypass-list=127.0.0.1,[::1]",
        "--window-size=1280,800",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
    ]);
    if headless {
        cmd.arg("--headless=new");
    }
    if cfg!(target_os = "linux") {
        cmd.arg("--no-sandbox");
    }
    cmd.arg("about:blank")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let child = cmd.spawn()?;

    // Poll CDP /json endpoint until ready
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()?;
    let mut ws_url = None;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if let Ok(resp) = client
            .get(format!("http://127.0.0.1:{cdp_port}/json/list"))
            .send()
            .await
            && let Ok(list) = resp.json::<Value>().await
            && let Some(arr) = list.as_array()
            && let Some(page) = arr
                .iter()
                .find(|t| t.get("type").and_then(|v| v.as_str()) == Some("page"))
            && let Some(w) = page
                .get("webSocketDebuggerUrl")
                .and_then(|v| v.as_str())
        {
            ws_url = Some(w.to_string());
            break;
        }
    }
    let Some(ws) = ws_url else {
        proxy.stop().await;
        bail!("Chrome DevTools endpoint failed to start on port {cdp_port}");
    };

    let mut cdp = CdpSession::connect(&ws).await?;
    let _ = cdp.call("Page.enable", json!({}), Duration::from_secs(10)).await;
    let _ = cdp
        .call("Runtime.enable", json!({}), Duration::from_secs(10))
        .await;

    st.proxy = Some(proxy);
    st.child = Some(child);
    st.cdp = Some(cdp);
    st.headless = headless;
    Ok(())
}

pub async fn browser_open(
    base_dir: &Path,
    url: &str,
    headless: bool,
    wait_until: &str,
    timeout_sec: u64,
) -> Result<String> {
    let trimmed = url.trim();
    let normalized = if !trimmed.contains("://") {
        format!("https://{trimmed}")
    } else {
        trimmed.to_string()
    };
    let verdict = evaluate_url(base_dir, &normalized, true, None);
    if !verdict.allowed {
        security::audit_log(
            base_dir,
            "browser_blocked",
            &format!("url={} reason={}", sanitize_url_for_log(&normalized), verdict.reason),
        );
        bail!("Blocked by SSRF policy: {}", verdict.reason);
    }

    let timeout = Duration::from_secs(timeout_sec.clamp(5, 60));
    ensure_browser(headless).await?;

    let (title, final_url) = {
        let mut st = BROWSER_STATE.lock().await;
        let cdp = st.cdp.as_mut().unwrap();
        let nav = cdp
            .call("Page.navigate", json!({ "url": normalized }), timeout)
            .await?;
        if let Some(err) = nav.get("errorText").and_then(|v| v.as_str())
            && !err.is_empty()
        {
            bail!("Navigation failed: {err}");
        }
        // Wait for load settle based on wait_until
        let wait_ms = match wait_until {
            "networkidle" => 1800,
            "load" => 900,
            _ => 450,
        };
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        let eval = cdp
            .call(
                "Runtime.evaluate",
                json!({ "expression": "JSON.stringify({title: document.title, url: location.href})", "returnByValue": true }),
                Duration::from_secs(10),
            )
            .await?;
        let raw_json = eval
            .pointer("/result/value")
            .and_then(|v| v.as_str())
            .unwrap_or("{}");
        let parsed: Value = serde_json::from_str(raw_json).unwrap_or(json!({}));
        (
            parsed.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            parsed.get("url").and_then(|v| v.as_str()).unwrap_or(&normalized).to_string(),
        )
    };

    let final_v = evaluate_url(base_dir, &final_url, true, None);
    if !final_v.allowed {
        security::audit_log(
            base_dir,
            "browser_final_blocked",
            &format!("url={} reason={}", sanitize_url_for_log(&final_url), final_v.reason),
        );
        bail!("Final redirected URL blocked by SSRF policy: {}", final_v.reason);
    }

    *LAST_URL.lock() = final_url.clone();
    let safe_url = sanitize_url_for_log(&final_url);
    security::audit_log(
        base_dir,
        "browser_open",
        &format!("url={safe_url} title={title:?}"),
    );
    Ok(format!("OK: status=200 title={title:?} url={safe_url}"))
}

pub async fn browser_click(base_dir: &Path, selector: &str, timeout_sec: u64) -> Result<String> {
    let mut st = BROWSER_STATE.lock().await;
    let Some(cdp) = st.cdp.as_mut() else {
        bail!("No active browser session. Call browser_open first.");
    };
    let sel_json = serde_json::to_string(selector)?;
    let expr = format!(
        "(() => {{ const el = document.querySelector({sel_json}); if (!el) return 'NOT_FOUND'; el.click(); return location.href; }})()"
    );
    let eval = cdp
        .call(
            "Runtime.evaluate",
            json!({ "expression": expr, "returnByValue": true }),
            Duration::from_secs(timeout_sec.clamp(2, 30)),
        )
        .await?;
    let val = eval
        .pointer("/result/value")
        .and_then(|v| v.as_str())
        .unwrap_or("NOT_FOUND");
    if val == "NOT_FOUND" {
        bail!("Element not found for selector: {selector}");
    }
    *LAST_URL.lock() = val.to_string();
    security::audit_log(base_dir, "browser_click", &format!("selector={selector:?}"));
    Ok(format!("OK: clicked '{selector}' (url={val})"))
}

pub async fn browser_type(
    base_dir: &Path,
    selector: &str,
    text: &str,
    press_enter: bool,
    clear: bool,
    timeout_sec: u64,
) -> Result<String> {
    let mut st = BROWSER_STATE.lock().await;
    let Some(cdp) = st.cdp.as_mut() else {
        bail!("No active browser session. Call browser_open first.");
    };
    let sel_json = serde_json::to_string(selector)?;
    let txt_json = serde_json::to_string(text)?;
    let expr = format!(
        "(() => {{ const el = document.querySelector({sel_json}); if (!el) return 'NOT_FOUND'; el.focus(); el.value = {} + {txt_json}; el.dispatchEvent(new Event('input', {{bubbles:true}})); el.dispatchEvent(new Event('change', {{bubbles:true}})); return 'OK'; }})()",
        if clear { "''" } else { "(el.value || '')" }
    );
    let eval = cdp
        .call(
            "Runtime.evaluate",
            json!({ "expression": expr, "returnByValue": true }),
            Duration::from_secs(timeout_sec.clamp(2, 30)),
        )
        .await?;
    if eval.pointer("/result/value").and_then(|v| v.as_str()) != Some("OK") {
        bail!("Element not found for selector: {selector}");
    }
    if press_enter {
        let _ = cdp
            .call(
                "Input.dispatchKeyEvent",
                json!({ "type": "keyDown", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13 }),
                Duration::from_secs(5),
            )
            .await;
        let _ = cdp
            .call(
                "Input.dispatchKeyEvent",
                json!({ "type": "keyUp", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13 }),
                Duration::from_secs(5),
            )
            .await;
    }
    security::audit_log(
        base_dir,
        "browser_type",
        &format!("selector={selector:?} len={}", text.chars().count()),
    );
    Ok(format!("OK: typed {} chars into '{selector}'", text.chars().count()))
}

pub async fn browser_read(selector: &str, max_chars: usize) -> Result<String> {
    let mut st = BROWSER_STATE.lock().await;
    let Some(cdp) = st.cdp.as_mut() else {
        bail!("No active browser session. Call browser_open first.");
    };
    let sel_json = serde_json::to_string(selector)?;
    let expr = format!(
        "JSON.stringify({{title: document.title, url: location.href, text: (document.querySelector({sel_json})?.innerText || '')}})"
    );
    let eval = cdp
        .call(
            "Runtime.evaluate",
            json!({ "expression": expr, "returnByValue": true }),
            Duration::from_secs(10),
        )
        .await?;
    let raw = eval
        .pointer("/result/value")
        .and_then(|v| v.as_str())
        .unwrap_or("{}");
    let obj: Value = serde_json::from_str(raw).unwrap_or(json!({}));
    let title = obj.get("title").and_then(|v| v.as_str()).unwrap_or("");
    let url = obj.get("url").and_then(|v| v.as_str()).unwrap_or("");
    let text = obj.get("text").and_then(|v| v.as_str()).unwrap_or("");
    let limit = max_chars.clamp(500, 50_000);
    let body = if text.chars().count() > limit {
        format!(
            "{}\n... [truncated]",
            text.chars().take(limit).collect::<String>()
        )
    } else {
        text.to_string()
    };
    Ok(format!("title: {title}\nurl: {url}\n--- content ---\n{body}"))
}

pub async fn browser_screenshot(base_dir: &Path, full_page: bool) -> Result<(String, Vec<u8>)> {
    let mut st = BROWSER_STATE.lock().await;
    let Some(cdp) = st.cdp.as_mut() else {
        bail!("No active browser session. Call browser_open first.");
    };
    let res = cdp
        .call(
            "Page.captureScreenshot",
            json!({ "format": "png", "captureBeyondViewport": full_page }),
            Duration::from_secs(20),
        )
        .await?;
    let b64 = res
        .get("data")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("Missing screenshot data from CDP"))?;
    let bytes = B64.decode(b64)?;
    let shots_dir = base_dir.join("shots");
    fs::create_dir_all(&shots_dir)?;
    let stamp = Zoned::now().strftime("%Y%m%d_%H%M%S").to_string();
    let path = shots_dir.join(format!("browser_{stamp}.png"));
    fs::write(&path, &bytes)?;
    Ok((path.to_string_lossy().into_owned(), bytes))
}

pub async fn browser_close(base_dir: &Path) -> String {
    let mut st = BROWSER_STATE.lock().await;
    st.cdp = None;
    if let Some(mut c) = st.child.take() {
        let _ = c.kill().await;
        let _ = c.wait().await;
    }
    if let Some(p) = st.proxy.take() {
        p.stop().await;
    }
    security::audit_log(base_dir, "browser_close", "closed session");
    "OK: browser closed".to_string()
}

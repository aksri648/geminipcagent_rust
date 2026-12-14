use anyhow::{Result, bail};
use regex::Regex;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use url::Url;

pub const MAX_HEADER_BYTES: usize = 65_536;
pub const MAX_CONNECTIONS: usize = 64;
pub const HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const CONNECT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub const WEBSOCKET_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const OVERLOAD_WRITE_TIMEOUT: Duration = Duration::from_millis(500);
pub const OVERLOAD_DRAIN_DEADLINE: Duration = Duration::from_millis(40);
pub const OVERLOAD_DRAIN_MAX_BYTES: usize = 65_536;

static BLOCKED_HOST_RES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"(?i)^localhost$",
        r"(?i)^localhost\.\w+$",
        r"(?i)^.*\.local$",
        r"(?i)^.*\.internal$",
        r"(?i)^.*\.corp$",
        r"(?i)^.*\.lan$",
    ]
    .iter()
    .map(|p| Regex::new(p).unwrap())
    .collect()
});

const ALLOWED_METHODS: &[&str] = &[
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT",
];

fn in_cidr_v4(ip: Ipv4Addr, net: [u8; 4], prefix: u8) -> bool {
    let ip_u = u32::from(ip);
    let net_u = u32::from(Ipv4Addr::from(net));
    let mask = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    (ip_u & mask) == (net_u & mask)
}

fn in_cidr_v6(ip: Ipv6Addr, net: [u8; 16], prefix: u8) -> bool {
    let ip_u = u128::from(ip);
    let net_u = u128::from(Ipv6Addr::from(net));
    let mask = if prefix == 0 {
        0
    } else {
        !0u128 << (128 - prefix)
    };
    (ip_u & mask) == (net_u & mask)
}

/// Checks the exact 28 CIDR blocklist (16 IPv4 + 12 IPv6) for private, loopback, and reserved ranges.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            const V4_NETS: &[([u8; 4], u8)] = &[
                ([0, 0, 0, 0], 8),
                ([10, 0, 0, 0], 8),
                ([100, 64, 0, 0], 10),
                ([127, 0, 0, 0], 8),
                ([169, 254, 0, 0], 16),
                ([172, 16, 0, 0], 12),
                ([192, 0, 0, 0], 24),
                ([192, 0, 2, 0], 24),
                ([192, 88, 99, 0], 24),
                ([192, 168, 0, 0], 16),
                ([198, 18, 0, 0], 15),
                ([198, 51, 100, 0], 24),
                ([203, 0, 113, 0], 24),
                ([224, 0, 0, 0], 4),
                ([240, 0, 0, 0], 4),
                ([255, 255, 255, 255], 32),
            ];
            V4_NETS.iter().any(|(net, p)| in_cidr_v4(v4, *net, *p))
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                let _ = mapped;
                return true; // ::ffff:0:0/96 is unconditionally blocked
            }
            const V6_NETS: &[([u8; 16], u8)] = &[
                ([0; 16], 128),                                                    // ::/128
                ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 128),          // ::1/128
                ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0], 96),     // ::ffff:0:0/96
                ([0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 96),  // 64:ff9b::/96
                ([0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 64),        // 100::/64
                ([0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 32),     // 2001::/32
                ([0x20, 0x01, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 28),  // 2001:10::/28
                ([0x20, 0x01, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 28),  // 2001:20::/28
                ([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 32), // 2001:db8::/32
                ([0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 7),         // fc00::/7
                ([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 10),     // fe80::/10
                ([0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 8),         // ff00::/8
            ];
            V6_NETS.iter().any(|(net, p)| in_cidr_v6(v6, *net, *p))
        }
    }
}

pub fn is_blocked_hostname(host: &str) -> bool {
    let h = host.trim().trim_matches(['[', ']']).trim_end_matches('.');
    BLOCKED_HOST_RES.iter().any(|re| re.is_match(h))
}

/// Validates and pins destination to a single public IP literal (prevents DNS rebinding TOCTOU).
pub fn validate_destination(host: &str, port: u16) -> Result<IpAddr> {
    if port == 0 {
        bail!("invalid destination port 0");
    }
    let host_n = host
        .trim()
        .to_ascii_lowercase()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_string();
    if host_n.is_empty() {
        bail!("empty destination host");
    }
    if is_blocked_hostname(&host_n) {
        bail!("blocked internal hostname: {host_n}");
    }
    if let Ok(lit) = host_n.parse::<IpAddr>() {
        if is_private_ip(lit) {
            bail!("blocked private/reserved IP literal: {lit}");
        }
        return Ok(lit);
    }
    let addrs: Vec<SocketAddr> = (host_n.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| anyhow::anyhow!("DNS resolution failed for {host_n}: {e}"))?
        .collect();
    if addrs.is_empty() {
        bail!("DNS resolution returned no addresses for {host_n}");
    }
    let mut v4_public = Vec::new();
    let mut v6_public = Vec::new();
    for sa in addrs {
        let ip = sa.ip();
        if is_private_ip(ip) {
            bail!("DNS rebinding guard blocked {host_n}: resolved to private/reserved IP {ip}");
        }
        match ip {
            IpAddr::V4(_) => v4_public.push(ip),
            IpAddr::V6(_) => v6_public.push(ip),
        }
    }
    v4_public
        .into_iter()
        .next()
        .or_else(|| v6_public.into_iter().next())
        .ok_or_else(|| anyhow::anyhow!("no public IP resolved for {host_n}"))
}

/// Injectable-resolver variant used by tests and `browser.rs`.
pub fn validate_destination_with_resolver(
    host: &str,
    port: u16,
    resolver: &dyn Fn(&str, u16) -> Result<Vec<IpAddr>>,
) -> Result<(IpAddr, Vec<IpAddr>)> {
    if port == 0 {
        bail!("invalid destination port 0");
    }
    let host_n = host
        .trim()
        .to_ascii_lowercase()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_string();
    if host_n.is_empty() {
        bail!("empty destination host");
    }
    if is_blocked_hostname(&host_n) {
        bail!("blocked internal hostname: {host_n}");
    }
    if let Ok(lit) = host_n.parse::<IpAddr>() {
        if is_private_ip(lit) {
            bail!("blocked private/reserved IP literal: {lit}");
        }
        return Ok((lit, vec![lit]));
    }
    let ips = resolver(&host_n, port)?;
    if ips.is_empty() {
        bail!("DNS resolution returned no addresses for {host_n}");
    }
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for ip in &ips {
        if is_private_ip(*ip) {
            bail!("DNS rebinding guard blocked {host_n}: resolved to private/reserved IP {ip}");
        }
        match ip {
            IpAddr::V4(_) => v4.push(*ip),
            IpAddr::V6(_) => v6.push(*ip),
        }
    }
    let pinned = v4
        .into_iter()
        .next()
        .or_else(|| v6.into_iter().next())
        .ok_or_else(|| anyhow::anyhow!("no public IP resolved"))?;
    Ok((pinned, ips))
}

#[derive(Default)]
pub struct ProxyMetrics {
    pub active: AtomicUsize,
    pub accepted: AtomicUsize,
    pub rejected: AtomicUsize,
    pub peak_active: AtomicUsize,
}

impl ProxyMetrics {
    pub fn snapshot(&self) -> Value {
        json!({
            "active": self.active.load(Ordering::Relaxed),
            "accepted": self.accepted.load(Ordering::Relaxed),
            "rejected": self.rejected.load(Ordering::Relaxed),
            "peak_active": self.peak_active.load(Ordering::Relaxed),
        })
    }

    fn inc_active(&self) {
        let cur = self.active.fetch_add(1, Ordering::Relaxed) + 1;
        let mut peak = self.peak_active.load(Ordering::Relaxed);
        while cur > peak {
            match self.peak_active.compare_exchange_weak(
                peak,
                cur,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => peak = actual,
            }
        }
    }
}

pub struct EgressProxy {
    port: u16,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    metrics: Arc<ProxyMetrics>,
}

impl EgressProxy {
    pub async fn start(bind_host: &str, bind_port: u16) -> Result<Self> {
        let listener = TcpListener::bind((bind_host, bind_port)).await?;
        let port = listener.local_addr()?.port();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let metrics = Arc::new(ProxyMetrics::default());
        let metrics_loop = metrics.clone();
        let sem = Arc::new(Semaphore::new(MAX_CONNECTIONS));

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_ok() && *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        let Ok((stream, _peer)) = accept_res else {
                            continue;
                        };
                        let Ok(permit) = sem.clone().try_acquire_owned() else {
                            metrics_loop.rejected.fetch_add(1, Ordering::Relaxed);
                            tokio::spawn(send_overload_503(stream));
                            continue;
                        };
                        metrics_loop.accepted.fetch_add(1, Ordering::Relaxed);
                        metrics_loop.inc_active();
                        let mc = metrics_loop.clone();
                        tokio::spawn(async move {
                            let _ = handle_connection(stream).await;
                            mc.active.fetch_sub(1, Ordering::Relaxed);
                            drop(permit);
                        });
                    }
                }
            }
        });

        Ok(Self {
            port,
            shutdown_tx,
            task: Some(task),
            metrics,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn proxy_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn metrics(&self) -> Value {
        self.metrics.snapshot()
    }

    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), t).await;
        }
    }
}

async fn send_overload_503(mut stream: TcpStream) {
    let resp = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = tokio::time::timeout(OVERLOAD_WRITE_TIMEOUT, stream.write_all(resp)).await;
    let _ = stream.shutdown().await;
    let mut drained = 0usize;
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + OVERLOAD_DRAIN_DEADLINE;
    while drained < OVERLOAD_DRAIN_MAX_BYTES && tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, stream.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => drained += n,
        }
    }
}

async fn send_error(stream: &mut TcpStream, code: u16, reason: &str, msg: &str) {
    let body = format!("{msg}\n");
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn read_http_head(stream: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let split = pos + 4;
            let remainder = buf.split_off(split);
            return Ok((buf, remainder));
        }
        if buf.len() >= MAX_HEADER_BYTES {
            bail!("header_too_large");
        }
        let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut chunk))
            .await
            .map_err(|_| anyhow::anyhow!("read_timeout"))??;
        if n == 0 {
            bail!("incomplete_headers");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn parse_framing_headers(headers: &[(String, String)]) -> Result<usize, (u16, &'static str, &'static str)> {
    let mut has_te = false;
    let mut cl_values = Vec::new();
    for (k, v) in headers {
        let low = k.to_ascii_lowercase();
        if low == "transfer-encoding" {
            has_te = true;
        } else if low == "content-length" {
            cl_values.push(v.trim());
        }
    }
    if has_te && !cl_values.is_empty() {
        return Err((400, "Bad Request", "ambiguous framing"));
    }
    if has_te {
        return Err((501, "Not Implemented", "Transfer-Encoding not supported"));
    }
    if cl_values.len() > 1 {
        return Err((400, "Bad Request", "duplicate Content-Length"));
    }
    if let Some(val) = cl_values.first() {
        if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
            return Err((400, "Bad Request", "invalid Content-Length"));
        }
        return val
            .parse::<usize>()
            .map_err(|_| (400, "Bad Request", "invalid Content-Length"));
    }
    Ok(0)
}

fn parse_connect_authority(target: &str) -> Result<(String, u16)> {
    if let Some(rest) = target.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("malformed IPv6 authority"))?;
        let port = if after.is_empty() {
            443
        } else if let Some(ps) = after.strip_prefix(':') {
            ps.parse::<u16>()?
        } else {
            bail!("malformed IPv6 authority port");
        };
        Ok((host.to_string(), port))
    } else if let Some((h, ps)) = target.rsplit_once(':') {
        if h.contains(':') {
            bail!("unbracketed IPv6 authority");
        }
        Ok((h.to_string(), ps.parse::<u16>()?))
    } else {
        Ok((target.to_string(), 80))
    }
}

async fn handle_connection(mut client: TcpStream) -> Result<()> {
    let (head_bytes, leftover) = match read_http_head(&mut client).await {
        Ok(x) => x,
        Err(e) => {
            send_error(&mut client, 400, "Bad Request", &e.to_string()).await;
            return Ok(());
        }
    };
    let head_str = String::from_utf8_lossy(&head_bytes);
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        send_error(&mut client, 400, "Bad Request", "empty request line").await;
        return Ok(());
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 3 {
        send_error(&mut client, 400, "Bad Request", "malformed request line").await;
        return Ok(());
    }
    let method = parts[0].to_ascii_uppercase();
    let target = parts[1];
    if !ALLOWED_METHODS.contains(&method.as_str()) {
        send_error(&mut client, 405, "Method Not Allowed", "method not allowed").await;
        return Ok(());
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    if method == "CONNECT" {
        let (host, port) = match parse_connect_authority(target) {
            Ok(hp) => hp,
            Err(e) => {
                send_error(&mut client, 400, "Bad Request", &e.to_string()).await;
                return Ok(());
            }
        };
        let pinned_ip = match tokio::task::spawn_blocking(move || validate_destination(&host, port))
            .await
            .unwrap_or_else(|e| Err(anyhow::anyhow!("{e}")))
        {
            Ok(ip) => ip,
            Err(e) => {
                send_error(&mut client, 403, "Forbidden", &e.to_string()).await;
                return Ok(());
            }
        };
        let mut upstream = match tokio::time::timeout(
            Duration::from_secs(15),
            TcpStream::connect(SocketAddr::new(pinned_ip, port)),
        )
        .await
        {
            Ok(Ok(s)) => s,
            _ => {
                send_error(&mut client, 502, "Bad Gateway", "upstream connect failed").await;
                return Ok(());
            }
        };
        let ok_hdr = b"HTTP/1.1 200 Connection established\r\nProxy-Agent: gemini-pc-agent-egress\r\n\r\n";
        client.write_all(ok_hdr).await?;
        client.flush().await?;
        if !leftover.is_empty() {
            upstream.write_all(&leftover).await?;
        }
        relay_bidirectional(client, upstream, CONNECT_IDLE_TIMEOUT).await;
        return Ok(());
    }

    // Forward HTTP request
    let content_len = match parse_framing_headers(&headers) {
        Ok(n) => n,
        Err((code, reason, msg)) => {
            send_error(&mut client, code, reason, msg).await;
            return Ok(());
        }
    };
    let parsed = match Url::parse(target) {
        Ok(u) => u,
        Err(_) => {
            send_error(&mut client, 400, "Bad Request", "invalid absolute URI").await;
            return Ok(());
        }
    };
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        send_error(&mut client, 400, "Bad Request", "unsupported scheme").await;
        return Ok(());
    }
    let Some(host) = parsed.host_str().map(|s| s.to_string()) else {
        send_error(&mut client, 400, "Bad Request", "missing host").await;
        return Ok(());
    };
    let port = parsed.port_or_known_default().unwrap_or(80);
    let host_for_val = host.clone();
    let pinned_ip = match tokio::task::spawn_blocking(move || validate_destination(&host_for_val, port))
        .await
        .unwrap_or_else(|e| Err(anyhow::anyhow!("{e}")))
    {
        Ok(ip) => ip,
        Err(e) => {
            send_error(&mut client, 403, "Forbidden", &e.to_string()).await;
            return Ok(());
        }
    };

    let mut body = leftover;
    if body.len() > content_len {
        body.truncate(content_len);
    }
    while body.len() < content_len {
        let mut chunk = vec![0u8; (content_len - body.len()).min(16_384)];
        match tokio::time::timeout(Duration::from_secs(15), client.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => {
                send_error(&mut client, 400, "Bad Request", "incomplete request body").await;
                return Ok(());
            }
            Ok(Ok(n)) => body.extend_from_slice(&chunk[..n]),
        }
    }

    let mut upstream = match tokio::time::timeout(
        Duration::from_secs(15),
        TcpStream::connect(SocketAddr::new(pinned_ip, port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => {
            send_error(&mut client, 502, "Bad Gateway", "upstream connect failed").await;
            return Ok(());
        }
    };

    let mut origin_path = parsed.path().to_string();
    if origin_path.is_empty() {
        origin_path = "/".to_string();
    }
    if let Some(q) = parsed.query() {
        origin_path.push('?');
        origin_path.push_str(q);
    }
    let host_hdr = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let is_ws_upgrade = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket"));

    let mut out_req = format!("{method} {origin_path} HTTP/1.1\r\nHost: {host_hdr}\r\n");
    for (k, v) in &headers {
        let low = k.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "host" | "proxy-connection" | "proxy-authorization"
        ) {
            continue;
        }
        if low == "connection" && !is_ws_upgrade {
            continue;
        }
        out_req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !is_ws_upgrade {
        out_req.push_str("Connection: close\r\n");
    }
    out_req.push_str("\r\n");
    upstream.write_all(out_req.as_bytes()).await?;
    if !body.is_empty() {
        upstream.write_all(&body).await?;
    }
    upstream.flush().await?;

    if is_ws_upgrade {
        let mut head = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            match tokio::time::timeout(HTTP_IDLE_TIMEOUT, upstream.read(&mut tmp)).await {
                Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                Ok(Ok(n)) => {
                    head.extend_from_slice(&tmp[..n]);
                    client.write_all(&tmp[..n]).await?;
                    client.flush().await?;
                    if head.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    if head.len() > MAX_HEADER_BYTES {
                        break;
                    }
                }
            }
        }
        let first_line = String::from_utf8_lossy(&head)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        if first_line.contains(" 101 ") {
            relay_bidirectional(client, upstream, WEBSOCKET_IDLE_TIMEOUT).await;
            return Ok(());
        }
    }

    // One-way response pump
    let mut buf = [0u8; 16_384];
    loop {
        match tokio::time::timeout(HTTP_IDLE_TIMEOUT, upstream.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => {
                if client.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = client.flush().await;
    Ok(())
}

async fn relay_bidirectional(mut a: TcpStream, mut b: TcpStream, idle: Duration) {
    let mut abuf = [0u8; 16_384];
    let mut bbuf = [0u8; 16_384];
    let deadline = tokio::time::sleep(idle);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            r = a.read(&mut abuf) => {
                match r {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                        if b.write_all(&abuf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            r = b.read(&mut bbuf) => {
                match r {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                        if a.write_all(&bbuf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }
    let _ = a.shutdown().await;
    let _ = b.shutdown().await;
}

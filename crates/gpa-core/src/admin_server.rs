use crate::agent_brain;
use crate::capabilities;
use crate::config;
use crate::file_io;
use crate::lifecycle;
use crate::mcp_bridge;
use crate::oauth;
use crate::platform;
use crate::profiles;
use crate::security;
use crate::supervisor;
use crate::tailscale;
use crate::tool_registry::ToolRegistry;
use crate::watchdog;
use anyhow::Result;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use futures::stream;
use jiff::Zoned;
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

const EMBED_INDEX_HTML: &str = include_str!("../../../web/index.html");
const EMBED_APP_JS: &str = include_str!("../../../web/app.js");
const EMBED_STYLE_CSS: &str = include_str!("../../../web/style.css");
const EMBED_I18N_JS: &str = include_str!("../../../web/i18n.js");

pub const SESSION_COOKIE_NAME: &str = "gemini_admin_session";
pub const ALLOWED_LOG_FILES: &[&str] = &[
    "actions.log",
    "server.out.log",
    "server.err.log",
    "watchdog.log",
    "watchdog.out.log",
    "watchdog.err.log",
    "admin.out.log",
    "admin.err.log",
    "tunnel.log",
    "tunnel.err.log",
];

static AUDIT_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[([^\]]+)\]\s+(\S+)\s+::\s*(.*)$").unwrap());
static TPL_PLACEHOLDER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{([a-zA-Z0-9_]+)\}\}").unwrap());

#[derive(Default)]
struct AdminRuntime {
    revoked_jtis: HashSet<String>,
    session_last_seen: HashMap<String, f64>,
    login_fails: HashMap<String, VecDeque<f64>>,
    pending_totp_secret: Option<String>,
    sys_history: VecDeque<Value>,
    update_cache: Option<(Instant, Value)>,
    fallback_jwt_key: Option<[u8; 32]>,
}

static ADMIN_RT: LazyLock<Mutex<AdminRuntime>> =
    LazyLock::new(|| Mutex::new(AdminRuntime::default()));

#[derive(Clone)]
pub struct AdminState {
    pub base_dir: Arc<PathBuf>,
    pub port: u16,
}

fn admin_token(base: &Path) -> String {
    let cfg_val = config::load_from(base, false);
    let tf = config::get_str(&cfg_val, "admin.token_file", "admin-token.txt");
    config::read_token_file(base, &tf)
}

fn jwt_signing_key(base: &Path) -> Vec<u8> {
    let tok = admin_token(base);
    if !tok.is_empty() {
        let mut h = Sha256::new();
        h.update(format!("gemini-pc-agent-admin-jwt-v1:{tok}").as_bytes());
        return h.finalize().to_vec();
    }
    let mut rt = ADMIN_RT.lock();
    rt.fallback_jwt_key
        .get_or_insert_with(rand::random)
        .to_vec()
}

fn sign_jwt(base: &Path, ttl_minutes: i64) -> (String, String, i64) {
    let clamped = ttl_minutes.clamp(5, 43_200);
    let now = security::now_secs() as i64;
    let exp = now + clamped * 60;
    let jti: [u8; 16] = rand::random();
    let csrf: [u8; 16] = rand::random();
    let jti_s = hex::encode(jti);
    let csrf_s = hex::encode(csrf);
    let hdr = B64URL.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = json!({
        "sub": "admin",
        "jti": jti_s,
        "csrf": csrf_s,
        "ttl": clamped * 60,
        "iat": now,
        "exp": exp,
    });
    let pay = B64URL.encode(payload.to_string().as_bytes());
    let signing = format!("{hdr}.{pay}");
    let key = jwt_signing_key(base);
    let sig = B64URL.encode(security::hmac_sha256(&key, signing.as_bytes()));
    (format!("{signing}.{sig}"), csrf_s, clamped)
}

fn verify_jwt(base: &Path, token: &str) -> Option<Value> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let signing = format!("{}.{}", parts[0], parts[1]);
    let key = jwt_signing_key(base);
    let expected = B64URL.encode(security::hmac_sha256(&key, signing.as_bytes()));
    if !security::constant_time_eq(&expected, parts[2]) {
        return None;
    }
    let pay_bytes = B64URL.decode(parts[1]).ok()?;
    let claims: Value = serde_json::from_slice(&pay_bytes).ok()?;
    let now = security::now_secs();
    if claims.get("exp").and_then(|v| v.as_f64()).unwrap_or(0.0) <= now {
        return None;
    }
    let jti = claims.get("jti").and_then(|v| v.as_str())?;
    let ttl = claims.get("ttl").and_then(|v| v.as_f64()).unwrap_or(7200.0);
    let mut rt = ADMIN_RT.lock();
    if rt.revoked_jtis.contains(jti) {
        return None;
    }
    if let Some(&last) = rt.session_last_seen.get(jti)
        && now - last > ttl
    {
        return None;
    }
    rt.session_last_seen.insert(jti.to_string(), now);
    Some(claims)
}

struct AuthInfo {
    csrf_token: String,
    via_header: bool,
    jti: Option<String>,
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k.trim() == name
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

fn check_auth(base: &Path, headers: &HeaderMap, mutating: bool) -> Result<AuthInfo, Response> {
    let tok = admin_token(base);
    let hdr_tok = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        .or_else(|| headers.get("x-admin-token").and_then(|v| v.to_str().ok()));
    if let Some(cand) = hdr_tok
        && !tok.is_empty()
        && security::constant_time_eq(cand.trim(), &tok)
    {
        return Ok(AuthInfo {
            csrf_token: String::new(),
            via_header: true,
            jti: None,
        });
    }
    if let Some(cookie) = extract_cookie(headers, SESSION_COOKIE_NAME)
        && let Some(claims) = verify_jwt(base, &cookie)
    {
        let csrf = claims
            .get("csrf")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if mutating {
            let sent = headers
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if sent.is_empty() || !security::constant_time_eq(sent, &csrf) {
                return Err((
                    StatusCode::FORBIDDEN,
                    axum::Json(json!({"error": "invalid_csrf_token"})),
                )
                    .into_response());
            }
        }
        return Ok(AuthInfo {
            csrf_token: csrf,
            via_header: false,
            jti: claims.get("jti").and_then(|v| v.as_str()).map(|s| s.to_string()),
        });
    }
    Err((
        StatusCode::UNAUTHORIZED,
        axum::Json(json!({"error": "unauthorized"})),
    )
        .into_response())
}

fn client_ip(headers: &HeaderMap) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

async fn security_headers_mw(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:",
        ),
    );
    if path == "/" || path.starts_with("/static/") {
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache, must-revalidate"),
        );
    }
    resp
}

async fn index_handler(State(st): State<AdminState>) -> Response {
    let p = st.base_dir.join("web/index.html");
    let html = fs::read_to_string(p).unwrap_or_else(|_| EMBED_INDEX_HTML.to_string());
    Html(html).into_response()
}

async fn static_handler(
    State(st): State<AdminState>,
    AxPath(file): AxPath<String>,
) -> Response {
    if file.contains("..") || file.contains('/') || file.contains('\\') {
        return StatusCode::NOT_FOUND.into_response();
    }
    let disk = st.base_dir.join("web").join(&file);
    let (content_type, body) = match file.as_str() {
        "index.html" => ("text/html; charset=utf-8", fs::read(&disk).unwrap_or_else(|_| EMBED_INDEX_HTML.as_bytes().to_vec())),
        "app.js" => ("application/javascript; charset=utf-8", fs::read(&disk).unwrap_or_else(|_| EMBED_APP_JS.as_bytes().to_vec())),
        "style.css" => ("text/css; charset=utf-8", fs::read(&disk).unwrap_or_else(|_| EMBED_STYLE_CSS.as_bytes().to_vec())),
        "i18n.js" => ("application/javascript; charset=utf-8", fs::read(&disk).unwrap_or_else(|_| EMBED_I18N_JS.as_bytes().to_vec())),
        _ => {
            if !disk.is_file() {
                return StatusCode::NOT_FOUND.into_response();
            }
            let mime = match Path::new(&file).extension().and_then(|e| e.to_str()).unwrap_or("") {
                "svg" => "image/svg+xml",
                "png" => "image/png",
                "jpg" | "jpeg" => "image/jpeg",
                "webp" => "image/webp",
                "json" => "application/json",
                _ => "application/octet-stream",
            };
            (mime, fs::read(&disk).unwrap_or_default())
        }
    };
    let mut resp = body.into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}

async fn health_handler(State(st): State<AdminState>) -> impl IntoResponse {
    let cfg_val = config::load_from(&st.base_dir, false);
    let node = config::get_node_name(&cfg_val);
    let has_tok = !admin_token(&st.base_dir).is_empty();
    axum::Json(json!({
        "status": "ok",
        "service": format!("{node}Admin"),
        "node_name": node,
        "platform": platform::os_family(),
        "version": config::get_app_version(&st.base_dir),
        "bind": "127.0.0.1",
        "port": st.port,
        "mcp_port": config::get_i64(&cfg_val, "server.port", 8767),
        "auth": if has_tok { "admin-token" } else { "unconfigured" },
        "now": security::iso_now(),
    }))
}

async fn api_auth_info(State(st): State<AdminState>) -> impl IntoResponse {
    axum::Json(json!({ "totp_required": oauth::is_totp_required(&st.base_dir) }))
}

async fn api_login(
    State(st): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = client_ip(&headers);
    let now = security::now_secs();
    {
        let mut rt = ADMIN_RT.lock();
        let dq = rt.login_fails.entry(ip.clone()).or_default();
        while let Some(&t) = dq.front() {
            if now - t > 300.0 {
                dq.pop_front();
            } else {
                break;
            }
        }
        if dq.len() >= 5 {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                axum::Json(json!({"error": "too_many_attempts", "retry_after_sec": 300})),
            )
                .into_response();
        }
    }
    let payload: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let tok_cand = payload.get("token").and_then(|v| v.as_str()).unwrap_or("").trim();
    let expected = admin_token(&st.base_dir);
    if expected.is_empty() || !security::constant_time_eq(tok_cand, &expected) {
        ADMIN_RT.lock().login_fails.entry(ip).or_default().push_back(now);
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({"error": "unauthorized"})),
        )
            .into_response();
    }
    if oauth::is_totp_required(&st.base_dir) {
        let code = payload.get("totp_code").and_then(|v| v.as_str()).unwrap_or("");
        let secret = security::load_totp_secret(&st.base_dir);
        if !security::totp_verify(&secret, code, 1) {
            ADMIN_RT.lock().login_fails.entry(ip).or_default().push_back(now);
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({"error": "invalid_totp", "totp_required": true})),
            )
                .into_response();
        }
    }
    ADMIN_RT.lock().login_fails.remove(&ip);
    let cfg_val = config::load_from(&st.base_dir, false);
    let default_min = config::get_i64(&cfg_val, "admin.session_minutes", 120);
    let remember = payload
        .get("remember_minutes")
        .and_then(|v| v.as_i64())
        .unwrap_or(default_min);
    let (jwt, csrf, ttl_min) = sign_jwt(&st.base_dir, remember);
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={jwt}; HttpOnly; SameSite=Strict; Max-Age={}; Path=/",
        ttl_min * 60
    );
    let mut resp = (
        StatusCode::OK,
        axum::Json(json!({"ok": true, "csrf_token": csrf, "ttl_minutes": ttl_min})),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

async fn api_logout(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    let auth = match check_auth(&st.base_dir, &headers, true) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Some(jti) = auth.jti {
        ADMIN_RT.lock().revoked_jtis.insert(jti);
    }
    let mut resp = (StatusCode::OK, axum::Json(json!({"ok": true}))).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("gemini_admin_session=; HttpOnly; SameSite=Strict; Max-Age=0; Path=/"),
    );
    resp
}

async fn api_me(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    match check_auth(&st.base_dir, &headers, false) {
        Ok(a) => (
            StatusCode::OK,
            axum::Json(json!({
                "authenticated": true,
                "csrf_token": a.csrf_token,
                "via_header": a.via_header,
            })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({"authenticated": false})),
        )
            .into_response(),
    }
}

pub async fn build_status_payload(base: &Path, admin_port: u16, include_public: bool) -> Value {
    let cfg_val = config::load_from(base, false);
    let srv_port = config::get_i64(&cfg_val, "server.port", 8767) as u16;
    let hb = watchdog::read_heartbeat(base);
    let hb_ts = hb.get("ts").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let hb_age = if hb_ts > 0.0 {
        Some(((security::now_secs() - hb_ts).max(0.0) * 10.0).round() / 10.0)
    } else {
        None
    };
    let wd_alive = hb_age.map(|a| a < 90.0).unwrap_or(false);
    let pub_url = fs::read_to_string(base.join("public-url.txt"))
        .unwrap_or_default()
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .ok();
    let mcp_health = if let Some(ref cl) = client {
        match cl
            .get(format!("http://127.0.0.1:{srv_port}/health"))
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => {
                let data = r.json::<Value>().await.unwrap_or(json!({}));
                json!({ "ok": true, "data": data })
            }
            Ok(r) => json!({ "ok": false, "error": format!("HTTP {}", r.status()) }),
            Err(e) => json!({ "ok": false, "error": e.to_string() }),
        }
    } else {
        json!({ "ok": false, "error": "client init failed" })
    };

    let caps = capabilities::get_platform_capabilities();
    let active_jobs = supervisor::get_supervisor(base).active_count();
    let node = capabilities::build_node_summary(base, &cfg_val, active_jobs, Some(&caps));
    let autostart = node["autostart"].clone();
    let auto_enabled = autostart
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut out = json!({
        "now": security::iso_now(),
        "watchdog_alive": wd_alive,
        "heartbeat_age_sec": hb_age,
        "heartbeat": hb,
        "state": watchdog::read_state(base),
        "admin": { "host": "127.0.0.1", "port": admin_port },
        "public_url": pub_url,
        "mcp_health": mcp_health,
        "autostart": autostart,
        "autostart_enabled": auto_enabled,
        "node": node,
        "config_summary": {
            "server_name": config::get_node_name(&cfg_val),
            "mode": config::get_str(&cfg_val, "tunnel.mode", "tailscale"),
            "expose": config::get_str(&cfg_val, "tunnel.expose", "private"),
            "https_port": config::get_i64(&cfg_val, "tunnel.https_port", 443),
            "force_overwrite": config::get_bool(&cfg_val, "tunnel.force_overwrite", false),
            "server_port": srv_port,
            "admin_port": admin_port,
            "default_policy": config::get_str(&cfg_val, "security.default_policy", "deny"),
            "access_scope": cfg_val.pointer("/security/access_scope").cloned().unwrap_or(json!({})),
        },
    });

    if include_public && !pub_url.is_empty() && let Some(ref cl) = client {
        let probe_url = format!("{}/health", pub_url.trim_end_matches('/'));
        out["public_health"] = match cl.get(&probe_url).send().await {
            Ok(r) if r.status().is_success() => json!({ "ok": true, "data": r.json::<Value>().await.unwrap_or(json!({})) }),
            Ok(r) => json!({ "ok": false, "error": format!("HTTP {}", r.status()) }),
            Err(e) => json!({ "ok": false, "error": e.to_string() }),
        };
    }
    out
}

pub fn sample_system_with_history() -> Value {
    let cur = platform::collect_system_sample();
    let mut rt = ADMIN_RT.lock();
    rt.sys_history.push_back(json!({
        "ts": cur["ts"],
        "cpu_pct": cur["cpu_pct"],
        "ram_pct": cur["ram_pct"],
    }));
    while rt.sys_history.len() > 30 {
        rt.sys_history.pop_front();
    }
    let hist: Vec<Value> = rt.sys_history.iter().cloned().collect();
    json!({ "current": cur, "history": hist })
}

async fn api_status(
    State(st): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    let inc_pub = matches!(
        q.get("public").map(|s| s.as_str()),
        Some("1") | Some("true")
    );
    axum::Json(build_status_payload(&st.base_dir, st.port, inc_pub).await).into_response()
}

async fn api_tunnel_status(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    axum::Json(tailscale::get_live_status(&st.base_dir)).into_response()
}

fn semver_tuple(v: &str) -> (u64, u64, u64) {
    let clean = v.trim().trim_start_matches('v').split('-').next().unwrap_or("");
    let mut it = clean.split('.').map(|s| s.parse::<u64>().unwrap_or(0));
    (it.next().unwrap_or(0), it.next().unwrap_or(0), it.next().unwrap_or(0))
}

async fn api_update_check(
    State(st): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    let force = matches!(
        q.get("force").map(|s| s.as_str()),
        Some("1") | Some("true") | Some("yes")
    );
    if !force
        && let Some((ts, cached)) = ADMIN_RT.lock().update_cache.clone()
        && ts.elapsed() < Duration::from_secs(6 * 3600)
    {
        let mut out = cached;
        out["cached"] = json!(true);
        return axum::Json(out).into_response();
    }
    let current = config::get_app_version(&st.base_dir);
    let url = "https://api.github.com/repos/AmajinXLab/gemini-pc-agent/releases/latest";
    let res = match reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent("gemini-pc-agent-rust")
        .build()
    {
        Ok(cl) => match cl.get(url).send().await {
            Ok(r) if r.status().is_success() => {
                let data: Value = r.json().await.unwrap_or(json!({}));
                let latest = data
                    .get("tag_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&current)
                    .trim_start_matches('v')
                    .to_string();
                let avail = semver_tuple(&latest) > semver_tuple(&current);
                json!({
                    "current": current,
                    "latest": latest,
                    "update_available": avail,
                    "release_url": data.get("html_url").and_then(|v| v.as_str()).unwrap_or(""),
                    "release_name": data.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    "checked_at": security::iso_now(),
                    "cached": false,
                })
            }
            Ok(r) => json!({
                "current": current, "latest": current, "update_available": false,
                "release_url": "", "release_name": "", "checked_at": security::iso_now(),
                "cached": false, "error": format!("HTTP {}", r.status()),
            }),
            Err(e) => json!({
                "current": current, "latest": current, "update_available": false,
                "release_url": "", "release_name": "", "checked_at": security::iso_now(),
                "cached": false, "error": e.to_string(),
            }),
        },
        Err(e) => json!({
            "current": current, "latest": current, "update_available": false,
            "release_url": "", "release_name": "", "checked_at": security::iso_now(),
            "cached": false, "error": e.to_string(),
        }),
    };
    ADMIN_RT.lock().update_cache = Some((Instant::now(), res.clone()));
    axum::Json(res).into_response()
}

async fn api_system(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    axum::Json(sample_system_with_history()).into_response()
}

async fn api_config_get(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    axum::Json(config::get_redacted(&st.base_dir)).into_response()
}

async fn api_config_put(State(st): State<AdminState>, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_json"}))).into_response();
    };
    if !payload.is_object() {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "payload must be a JSON object"}))).into_response();
    }
    let old_cfg = config::load_from(&st.base_dir, false);
    match config::save_to(&st.base_dir, &payload) {
        Ok(new_cfg) => {
            watchdog::sync_runtime_from_config(&st.base_dir, &new_cfg);
            let rkeys = config::diff_restart_keys(&old_cfg, &new_cfg);
            axum::Json(json!({
                "ok": true,
                "config": config::get_redacted_from(&st.base_dir, &new_cfg),
                "restart_required": !rkeys.is_empty(),
                "restart_keys": rkeys,
            }))
            .into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, axum::Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn api_config_reset(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let old_cfg = config::load_from(&st.base_dir, false);
    match config::reset_defaults(&st.base_dir) {
        Ok(new_cfg) => {
            ToolRegistry::clear_all_external();
            watchdog::sync_runtime_from_config(&st.base_dir, &new_cfg);
            let rkeys = config::diff_restart_keys(&old_cfg, &new_cfg);
            axum::Json(json!({
                "ok": true,
                "config": config::get_redacted_from(&st.base_dir, &new_cfg),
                "restart_required": !rkeys.is_empty(),
                "restart_keys": rkeys,
            }))
            .into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn api_migration_status(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    axum::Json(json!({
        "migration_pending": config::is_migration_pending(&st.base_dir),
        "report": config::get_migration_report(&st.base_dir),
        "preview": config::get_migration_preview(&st.base_dir),
    }))
    .into_response()
}

async fn api_migration_consent(
    State(st): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_json"}))).into_response();
    };
    let action = payload.get("action").and_then(|v| v.as_str()).unwrap_or("");
    let fp = payload.get("preview_fingerprint").and_then(|v| v.as_str());
    match config::apply_migration_consent(&st.base_dir, action, fp) {
        Ok(res) => axum::Json(res).into_response(),
        Err(e) if e.to_string().contains("stale_preview") => (
            StatusCode::CONFLICT,
            axum::Json(json!({"error": "stale_preview", "message": "Config changed since preview was loaded."})),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, axum::Json(json!({"error": e.to_string()}))).into_response(),
    }
}

fn parse_audit_entries(base: &Path, limit: usize) -> Vec<Value> {
    let txt = supervisor::tail_log_file(&security::action_log_path(base), limit, 524_288);
    txt.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            if let Some(caps) = AUDIT_LINE_RE.captures(l) {
                json!({
                    "timestamp": caps[1].to_string(),
                    "tool": caps[2].to_string(),
                    "detail": security::sanitize_output(base, &caps[3]),
                })
            } else {
                json!({
                    "timestamp": "",
                    "tool": "log",
                    "detail": security::sanitize_output(base, l),
                })
            }
        })
        .collect()
}

fn tool_call_counts_7d(base: &Path) -> HashMap<String, usize> {
    let mut counts = HashMap::new();
    for entry in parse_audit_entries(base, 2000) {
        if let Some(tool) = entry.get("tool").and_then(|v| v.as_str()) {
            *counts.entry(tool.to_string()).or_insert(0) += 1;
        }
    }
    counts
}

async fn api_tools_get(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    let cfg_val = config::load_from(&st.base_dir, false);
    let caps = capabilities::get_platform_capabilities();
    let calls = tool_call_counts_7d(&st.base_dir);
    let tp = cfg_val.pointer("/security/tool_policy").and_then(|v| v.as_object());
    let tools_list: Vec<Value> = ToolRegistry::list_all()
        .into_iter()
        .map(|spec| {
            let (avail, reason) = capabilities::is_tool_available(&spec.name, &caps);
            let override_pol = tp
                .and_then(|m| m.get(&spec.name))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            json!({
                "name": spec.name,
                "category": spec.category,
                "read_only": spec.read_only_hint,
                "policy": security::effective_policy(&spec.name, &cfg_val),
                "override": override_pol,
                "calls_7d": calls.get(&spec.name).copied().unwrap_or(0),
                "available": avail,
                "unavailable_reason": reason,
            })
        })
        .collect();

    axum::Json(json!({
        "tools": tools_list,
        "default_policy": config::get_str(&cfg_val, "security.default_policy", "deny"),
        "require_approval": config::get_bool(&cfg_val, "security.require_approval", true),
        "capabilities": caps,
    }))
    .into_response()
}

async fn api_tools_policy_put(
    State(st): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_json"}))).into_response();
    };
    let mut cfg_val = config::load_from(&st.base_dir, true);
    if !cfg_val["security"]["tool_policy"].is_object() {
        cfg_val["security"]["tool_policy"] = json!({});
    }

    if let Some(preset) = payload.get("preset").and_then(|v| v.as_str()) {
        let mut tp = Map::new();
        match preset {
            "all_ask" => {
                for spec in ToolRegistry::list_all() {
                    tp.insert(spec.name, json!("ask"));
                }
            }
            "read_only" => {
                for spec in ToolRegistry::list_all() {
                    tp.insert(spec.name, json!(if spec.read_only_hint { "allow" } else { "deny" }));
                }
            }
            "all_allow" => {
                for spec in ToolRegistry::list_all() {
                    tp.insert(spec.name, json!("allow"));
                }
            }
            "reset" => {}
            other => {
                return (
                    StatusCode::BAD_REQUEST,
                    axum::Json(json!({"error": format!("unknown preset: {other}")})),
                )
                    .into_response();
            }
        }
        cfg_val["security"]["tool_policy"] = Value::Object(tp);
        let _ = config::save_to(&st.base_dir, &cfg_val);
        return axum::Json(json!({"ok": true, "preset": preset})).into_response();
    }

    let tool = payload.get("tool").and_then(|v| v.as_str()).unwrap_or("");
    let pol = payload.get("policy").and_then(|v| v.as_str()).unwrap_or("");
    if !ToolRegistry::is_registered(tool) {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"error": format!("unknown tool: {tool}")})),
        )
            .into_response();
    }
    if !matches!(pol, "allow" | "ask" | "deny" | "") {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"error": format!("invalid policy: {pol}")})),
        )
            .into_response();
    }
    if let Some(m) = cfg_val["security"]["tool_policy"].as_object_mut() {
        if pol.is_empty() {
            m.remove(tool);
        } else {
            m.insert(tool.to_string(), json!(pol));
        }
    }
    let _ = config::save_to(&st.base_dir, &cfg_val);
    axum::Json(json!({
        "ok": true,
        "tool": tool,
        "effective_policy": security::effective_policy(tool, &cfg_val),
    }))
    .into_response()
}

async fn api_approvals_get(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    let items = security::list_approvals(&st.base_dir);
    let pending = items
        .iter()
        .filter(|i| i.get("status").and_then(|v| v.as_str()) == Some("pending"))
        .count();
    axum::Json(json!({ "items": items, "pending_count": pending })).into_response()
}

async fn api_approvals_decide(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(apr_id): AxPath<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_json"}))).into_response();
    };
    let dec = payload.get("decision").and_then(|v| v.as_str()).unwrap_or("");
    match security::decide_approval(&st.base_dir, &apr_id, dec) {
        Ok(item) => axum::Json(json!({"ok": true, "item": item})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, axum::Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn api_undo_get(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    let cfg_val = config::load_from(&st.base_dir, false);
    axum::Json(json!({
        "items": security::list_undo(&st.base_dir),
        "enabled": config::get_bool(&cfg_val, "security.undo_enabled", true),
    }))
    .into_response()
}

async fn api_undo_restore(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(snap_id): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    match security::restore_undo(&st.base_dir, &snap_id) {
        Ok(msg) => axum::Json(json!({"ok": true, "message": msg})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, axum::Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn api_undo_diff(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(snap_id): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    match security::undo_diff(&st.base_dir, &snap_id) {
        Ok(val) => axum::Json(val).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, axum::Json(json!({"error": "snapshot not found"}))).into_response(),
    }
}

pub fn tool_usage_stats(base: &Path, days: i64) -> Value {
    let clamped = days.clamp(1, 90);
    let entries = parse_audit_entries(base, 2000);
    let mut by_tool: HashMap<String, usize> = HashMap::new();
    let mut by_day: BTreeMap<String, usize> = BTreeMap::new();
    for e in &entries {
        let tool = e.get("tool").and_then(|v| v.as_str()).unwrap_or("log");
        *by_tool.entry(tool.to_string()).or_insert(0) += 1;
        let ts = e.get("timestamp").and_then(|v| v.as_str()).unwrap_or("");
        if ts.len() >= 10 {
            *by_day.entry(ts[..10].to_string()).or_insert(0) += 1;
        }
    }
    let mut top: Vec<(String, usize)> = by_tool.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1));
    top.truncate(20);
    let top_json: Vec<Value> = top.into_iter().map(|(t, c)| json!({"tool": t, "calls": c})).collect();
    let daily: Vec<Value> = by_day.into_iter().map(|(d, c)| json!({"date": d, "calls": c})).collect();
    json!({
        "days": clamped,
        "total_calls": entries.len(),
        "top_tools": top_json,
        "daily": daily,
    })
}

async fn api_stats_tools(
    State(st): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    let days: i64 = q.get("days").and_then(|s| s.parse().ok()).unwrap_or(7);
    axum::Json(tool_usage_stats(&st.base_dir, days)).into_response()
}

fn templates_file(base: &Path) -> PathBuf {
    base.join("templates.json")
}

async fn api_templates_get(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    let items = security::read_json_retry(&templates_file(&st.base_dir), json!([]));
    axum::Json(json!({ "items": items })).into_response()
}

async fn api_templates_post(
    State(st): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_json"}))).into_response();
    };
    let name = payload.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
    let tpl = payload.get("template").and_then(|v| v.as_str()).unwrap_or("").trim();
    let cwd = payload.get("cwd").and_then(|v| v.as_str()).unwrap_or("").trim();
    if name.is_empty() || tpl.is_empty() {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "name and template required"}))).into_response();
    }
    let mut phs = Vec::new();
    for cap in TPL_PLACEHOLDER_RE.captures_iter(tpl) {
        let p = cap[1].to_string();
        if !phs.contains(&p) {
            phs.push(p);
        }
    }
    let rb: [u8; 3] = rand::random();
    let item = json!({
        "id": format!("tpl_{}", hex::encode(rb)),
        "name": name,
        "template": tpl,
        "placeholders": phs,
        "cwd": cwd,
        "created_at": security::iso_now(),
    });
    let mut items = security::read_json_retry(&templates_file(&st.base_dir), json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    items.push(item.clone());
    let _ = security::write_json_atomic(&templates_file(&st.base_dir), &Value::Array(items));
    axum::Json(json!({"ok": true, "item": item})).into_response()
}

async fn api_templates_delete(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(tpl_id): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let mut items = security::read_json_retry(&templates_file(&st.base_dir), json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    let before = items.len();
    items.retain(|i| i.get("id").and_then(|v| v.as_str()) != Some(&tpl_id));
    if items.len() == before {
        return (StatusCode::NOT_FOUND, axum::Json(json!({"error": "not found"}))).into_response();
    }
    let _ = security::write_json_atomic(&templates_file(&st.base_dir), &Value::Array(items));
    axum::Json(json!({"ok": true})).into_response()
}

async fn api_templates_run(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(tpl_id): AxPath<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let items = security::read_json_retry(&templates_file(&st.base_dir), json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    let Some(tpl) = items.into_iter().find(|i| i.get("id").and_then(|v| v.as_str()) == Some(&tpl_id)) else {
        return (StatusCode::NOT_FOUND, axum::Json(json!({"error": "not found"}))).into_response();
    };
    let payload: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let params = payload.get("params").and_then(|v| v.as_object());
    let mut cmd = tpl.get("template").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if let Some(phs) = tpl.get("placeholders").and_then(|v| v.as_array()) {
        for p in phs.iter().filter_map(|v| v.as_str()) {
            let Some(val) = params.and_then(|m| m.get(p)).and_then(|v| v.as_str()) else {
                return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": format!("missing param: {p}")}))).into_response();
            };
            cmd = cmd.replace(&format!("{{{{{p}}}}}"), val);
        }
    }
    let spec = json!({ "command": cmd, "cwd": tpl.get("cwd").cloned().unwrap_or(json!("")) });
    match watchdog::execute_task_with_security(&st.base_dir, &spec, true) {
        Ok((ec, output)) => axum::Json(json!({"ok": true, "exit_code": ec, "output": output})).into_response(),
        Err(e) => (StatusCode::FORBIDDEN, axum::Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn api_totp_setup(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let secret = security::totp_generate_secret();
    let uri = security::totp_uri(&secret, "admin", "GeminiPCAgent");
    ADMIN_RT.lock().pending_totp_secret = Some(secret.clone());
    axum::Json(json!({"secret": secret, "uri": uri})).into_response()
}

async fn api_totp_enable(State(st): State<AdminState>, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let payload: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let code = payload.get("code").and_then(|v| v.as_str()).unwrap_or("");
    let Some(secret) = ADMIN_RT.lock().pending_totp_secret.clone() else {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "run /api/totp/setup first"}))).into_response();
    };
    if !security::totp_verify(&secret, code, 1) {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_totp_code"}))).into_response();
    }
    let _ = security::save_totp_secret(&st.base_dir, &secret);
    let _ = config::set_value_in(&st.base_dir, "admin.totp", json!(true));
    watchdog::rotate_integrity_key(&st.base_dir);
    ADMIN_RT.lock().pending_totp_secret = None;
    axum::Json(json!({"ok": true, "totp_enabled": true})).into_response()
}

async fn api_totp_disable(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let _ = security::clear_totp_secret(&st.base_dir);
    let _ = config::set_value_in(&st.base_dir, "admin.totp", json!(false));
    watchdog::invalidate_integrity_key(&st.base_dir);
    axum::Json(json!({"ok": true, "totp_enabled": false})).into_response()
}

async fn api_oauth_grants(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    axum::Json(oauth::list_grants_summary(&st.base_dir)).into_response()
}

async fn api_oauth_revoke_grant(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(gid): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    if gid.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "missing_grant_id"}))).into_response();
    }
    if oauth::revoke_grant(&st.base_dir, &gid, "admin_revoked") {
        axum::Json(json!({"ok": true, "grant_id": gid})).into_response()
    } else {
        (StatusCode::NOT_FOUND, axum::Json(json!({"error": "grant_not_found"}))).into_response()
    }
}

async fn api_oauth_revoke_all(
    State(st): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let payload: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let clear = payload
        .get("clear_clients")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let revoked = oauth::revoke_all_grants(&st.base_dir, clear, "admin_revoke_all");
    axum::Json(json!({"ok": true, "revoked": revoked, "clear_clients": clear})).into_response()
}

async fn api_oauth_password(
    State(st): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let payload: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    match payload.get("action").and_then(|v| v.as_str()).unwrap_or("") {
        "set" => {
            let pw = payload.get("password").and_then(|v| v.as_str()).unwrap_or("");
            match oauth::set_password(&st.base_dir, pw) {
                Ok(()) => axum::Json(json!({"ok": true, "custom_password_set": true})).into_response(),
                Err(e) => (StatusCode::BAD_REQUEST, axum::Json(json!({"error": e.to_string()}))).into_response(),
            }
        }
        "clear" => {
            let cleared = oauth::clear_password(&st.base_dir);
            axum::Json(json!({"ok": true, "custom_password_set": false, "cleared": cleared})).into_response()
        }
        _ => (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid action"}))).into_response(),
    }
}

async fn api_prompts_get(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    axum::Json(json!({"items": crate::tools::context::load_prompts(&st.base_dir)})).into_response()
}

async fn api_prompts_post(State(st): State<AdminState>, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_json"}))).into_response();
    };
    let title = payload.get("title").and_then(|v| v.as_str()).unwrap_or("").trim();
    let text = payload.get("text").and_then(|v| v.as_str()).unwrap_or("").trim();
    if title.is_empty() || text.is_empty() {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "title and text required"}))).into_response();
    }
    let tags: Vec<Value> = payload
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(|s| json!(s.trim()))).collect())
        .unwrap_or_default();
    let rb: [u8; 3] = rand::random();
    let item = json!({
        "id": format!("prm_{}", hex::encode(rb)),
        "title": title,
        "text": text,
        "tags": tags,
        "created_at": security::iso_now(),
    });
    let mut items = crate::tools::context::load_prompts(&st.base_dir);
    items.push(item.clone());
    let _ = security::write_json_atomic(
        &crate::tools::context::prompts_file(&st.base_dir),
        &Value::Array(items),
    );
    axum::Json(json!({"ok": true, "item": item})).into_response()
}

async fn api_prompts_delete(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(pid): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let mut items = crate::tools::context::load_prompts(&st.base_dir);
    let before = items.len();
    items.retain(|i| i.get("id").and_then(|v| v.as_str()) != Some(&pid));
    if items.len() == before {
        return (StatusCode::NOT_FOUND, axum::Json(json!({"error": "not found"}))).into_response();
    }
    let _ = security::write_json_atomic(
        &crate::tools::context::prompts_file(&st.base_dir),
        &Value::Array(items),
    );
    axum::Json(json!({"ok": true})).into_response()
}

fn is_safe_shot_name(name: &str) -> bool {
    if name.is_empty() || name.contains("..") || name.contains('/') || name.contains('\\') {
        return false;
    }
    let ext = Path::new(name)
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp")
}

async fn api_shots_list(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    let dir = st.base_dir.join("shots");
    let mut items = Vec::new();
    if let Ok(rd) = fs::read_dir(&dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !is_safe_shot_name(&name) {
                continue;
            }
            if let Ok(m) = e.metadata() {
                let mt = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                items.push((
                    mt,
                    json!({
                        "name": name,
                        "size_kb": ((m.len() as f64 / 1024.0) * 10.0).round() / 10.0,
                        "mtime": mt,
                        "url": format!("/api/shots/{name}"),
                    }),
                ));
            }
        }
    }
    items.sort_by(|a, b| b.0.cmp(&a.0));
    items.truncate(100);
    axum::Json(json!({"items": items.into_iter().map(|(_, v)| v).collect::<Vec<_>>()})).into_response()
}

async fn api_shots_get(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(filename): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    if !is_safe_shot_name(&filename) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let p = st.base_dir.join("shots").join(&filename);
    let Ok(bytes) = fs::read(&p) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mime = match Path::new(&filename).extension().and_then(|e| e.to_str()).unwrap_or("") {
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        _ => "image/png",
    };
    let mut resp = bytes.into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    resp
}

async fn api_shots_delete(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(filename): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    if !is_safe_shot_name(&filename) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let p = st.base_dir.join("shots").join(&filename);
    if !p.is_file() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let _ = fs::remove_file(p);
    axum::Json(json!({"ok": true})).into_response()
}

async fn api_tasks_get(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    let items = security::read_json_retry(&watchdog::tasks_file(&st.base_dir), json!([]));
    axum::Json(json!({"items": items})).into_response()
}

async fn api_tasks_post(State(st): State<AdminState>, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_json"}))).into_response();
    };
    let name = payload.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
    let command = payload.get("command").and_then(|v| v.as_str()).unwrap_or("").trim();
    let cwd = payload.get("cwd").and_then(|v| v.as_str()).unwrap_or("").trim();
    if name.is_empty() || command.is_empty() {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "name and command required"}))).into_response();
    }
    let cfg_val = config::load_from(&st.base_dir, false);
    let (ok_c, err_c) = security::check_command(&st.base_dir, command, &cfg_val);
    if !ok_c {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": err_c}))).into_response();
    }
    let mut args = Map::new();
    args.insert("command".to_string(), json!(command));
    if !cwd.is_empty() {
        args.insert("cwd".to_string(), json!(cwd));
    }
    let (ok_s, err_s) = security::check_access_scope("run_command", &mut args, &cfg_val);
    if !ok_s {
        return (StatusCode::FORBIDDEN, axum::Json(json!({"error": err_s}))).into_response();
    }
    let rb: [u8; 3] = rand::random();
    let mut item = json!({
        "id": format!("tsk_{}", hex::encode(rb)),
        "name": name,
        "command": command,
        "cwd": cwd,
        "schedule_type": payload.get("schedule_type").and_then(|v| v.as_str()).unwrap_or("interval"),
        "interval_minutes": payload.get("interval_minutes").and_then(|v| v.as_i64()).unwrap_or(60).max(1),
        "daily_time": payload.get("daily_time").and_then(|v| v.as_str()).unwrap_or("09:00"),
        "enabled": payload.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
        "last_run_ts": 0,
        "last_run_at": Value::Null,
        "last_exit_code": Value::Null,
        "last_output": "",
    });
    let mac = watchdog::compute_task_hmac(&st.base_dir, &item);
    item["hmac"] = json!(mac);
    let tp = watchdog::tasks_file(&st.base_dir);
    let mut items = security::read_json_retry(&tp, json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    items.push(item.clone());
    let _ = security::write_json_atomic(&tp, &Value::Array(items));
    axum::Json(json!({"ok": true, "item": item})).into_response()
}

async fn api_tasks_delete(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(tid): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let tp = watchdog::tasks_file(&st.base_dir);
    let mut items = security::read_json_retry(&tp, json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    let before = items.len();
    items.retain(|i| i.get("id").and_then(|v| v.as_str()) != Some(&tid));
    if items.len() == before {
        return (StatusCode::NOT_FOUND, axum::Json(json!({"error": "not found"}))).into_response();
    }
    let _ = security::write_json_atomic(&tp, &Value::Array(items));
    axum::Json(json!({"ok": true})).into_response()
}

async fn api_tasks_run(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(tid): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let items = security::read_json_retry(&watchdog::tasks_file(&st.base_dir), json!([]))
        .as_array()
        .cloned()
        .unwrap_or_default();
    let Some(task) = items.into_iter().find(|i| i.get("id").and_then(|v| v.as_str()) == Some(&tid)) else {
        return (StatusCode::NOT_FOUND, axum::Json(json!({"error": "not found"}))).into_response();
    };
    match watchdog::execute_task_with_security(&st.base_dir, &task, false) {
        Ok((ec, out)) => axum::Json(json!({"ok": true, "exit_code": ec, "output": out})).into_response(),
        Err(e) => (StatusCode::FORBIDDEN, axum::Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn api_jobs_list(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    axum::Json(json!({"items": supervisor::get_supervisor(&st.base_dir).list_jobs(50)})).into_response()
}

async fn api_jobs_get(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(jid): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    match supervisor::get_supervisor(&st.base_dir).get_job_detail(&jid, 120) {
        Some(d) => axum::Json(d).into_response(),
        None => (StatusCode::NOT_FOUND, axum::Json(json!({"error": "job not found"}))).into_response(),
    }
}

async fn api_jobs_stop(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(jid): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    match supervisor::get_supervisor(&st.base_dir).cancel_job(&jid) {
        Ok(msg) => axum::Json(json!({"ok": true, "message": msg})).into_response(),
        Err(e) => (StatusCode::NOT_FOUND, axum::Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn api_memory_get(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    let cfg_val = config::load_from(&st.base_dir, false);
    let mem_name = config::get_str(&cfg_val, "features.memory_file", "memory.md");
    let fname = Path::new(&mem_name)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "memory.md".to_string());
    let content = fs::read_to_string(st.base_dir.join(&fname)).unwrap_or_default();
    axum::Json(json!({"file": fname, "content": content})).into_response()
}

async fn api_memory_put(State(st): State<AdminState>, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_json"}))).into_response();
    };
    let content = payload.get("content").and_then(|v| v.as_str()).unwrap_or("");
    let cfg_val = config::load_from(&st.base_dir, false);
    let mem_name = config::get_str(&cfg_val, "features.memory_file", "memory.md");
    let fname = Path::new(&mem_name)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "memory.md".to_string());
    match file_io::atomic_write_text(&st.base_dir.join(&fname), content, "utf-8", false, true, Some("\n"), None) {
        Ok(_) => axum::Json(json!({"ok": true, "chars": content.chars().count()})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, axum::Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn api_agent_rules_get(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    axum::Json(agent_brain::load_rules(&st.base_dir)).into_response()
}

async fn api_agent_rules_put(
    State(st): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_json"}))).into_response();
    };
    let content = payload.get("content").and_then(|v| v.as_str()).unwrap_or("");
    let persona = payload.get("persona").and_then(|v| v.as_str());
    match agent_brain::save_rules(&st.base_dir, content, persona) {
        Ok(mut res) => {
            res["ok"] = json!(true);
            axum::Json(res).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, axum::Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn api_agent_rules_preset(
    State(st): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_json"}))).into_response();
    };
    let p = payload
        .get("persona")
        .or_else(|| payload.get("preset"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    match agent_brain::apply_persona_preset(&st.base_dir, p) {
        Ok(mut res) => {
            res["ok"] = json!(true);
            axum::Json(res).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, axum::Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn api_commands_recent(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    let entries = parse_audit_entries(&st.base_dir, 400);
    let mut cmds: Vec<Value> = entries
        .into_iter()
        .filter(|e| {
            matches!(
                e.get("tool").and_then(|v| v.as_str()),
                Some("run_command") | Some("job_started")
            )
        })
        .map(|e| {
            let det = e.get("detail").and_then(|v| v.as_str()).unwrap_or("");
            json!({
                "timestamp": e.get("timestamp").cloned().unwrap_or(json!("")),
                "shell": platform::default_shell(),
                "cwd": "",
                "command": det,
            })
        })
        .collect();
    cmds.reverse();
    cmds.truncate(25);
    axum::Json(json!({"items": cmds})).into_response()
}

async fn api_commands_rerun(
    State(st): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_json"}))).into_response();
    };
    let spec = json!({
        "command": payload.get("command").and_then(|v| v.as_str()).unwrap_or(""),
        "shell": payload.get("shell").and_then(|v| v.as_str()).unwrap_or(platform::default_shell()),
        "cwd": payload.get("cwd").and_then(|v| v.as_str()).unwrap_or(""),
    });
    match watchdog::execute_task_with_security(&st.base_dir, &spec, true) {
        Ok((ec, out)) => axum::Json(json!({"ok": true, "exit_code": ec, "output": out})).into_response(),
        Err(e) => (StatusCode::FORBIDDEN, axum::Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn api_export_obsidian(
    State(st): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let payload: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let limit = payload.get("limit").and_then(|v| v.as_i64()).unwrap_or(100).clamp(10, 500) as usize;
    let title = payload
        .get("title")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Gemini Agent Session");
    let cfg_val = config::load_from(&st.base_dir, false);
    let exp_dir_str = config::get_str(&cfg_val, "features.obsidian_export_dir", "");
    let exp_dir = if exp_dir_str.trim().is_empty() {
        st.base_dir.join("exports")
    } else {
        PathBuf::from(exp_dir_str.trim())
    };
    let _ = fs::create_dir_all(&exp_dir);
    let stamp = Zoned::now().strftime("%Y%m%d_%H%M%S").to_string();
    let out_path = exp_dir.join(format!("{stamp}_Gemini_Agent_Session.md"));
    let entries = parse_audit_entries(&st.base_dir, limit);
    let mut md = format!("# {title}\n\nExported: {}\n\n", security::iso_now());
    for e in &entries {
        md.push_str(&format!(
            "- `{}` **{}** — {}\n",
            e.get("timestamp").and_then(|v| v.as_str()).unwrap_or(""),
            e.get("tool").and_then(|v| v.as_str()).unwrap_or(""),
            e.get("detail").and_then(|v| v.as_str()).unwrap_or(""),
        ));
    }
    let _ = fs::write(&out_path, md);
    axum::Json(json!({
        "ok": true,
        "path": out_path.to_string_lossy().into_owned(),
        "count": entries.len(),
    }))
    .into_response()
}

async fn api_autostart_get(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    axum::Json(platform::autostart_status(&st.base_dir)).into_response()
}

async fn api_autostart_post(
    State(st): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let payload: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let enabled = payload.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
    match platform::set_autostart(&st.base_dir, enabled) {
        Ok(mut res) => {
            res["ok"] = json!(true);
            axum::Json(res).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(json!({"error": e.to_string(), "enabled": !enabled})),
        )
            .into_response(),
    }
}

async fn api_apps_open(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    axum::Json(json!({"apps": platform::open_apps_summary(40)})).into_response()
}

async fn api_profiles_get(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    axum::Json(profiles::list_profiles(&st.base_dir)).into_response()
}

async fn api_profiles_post(
    State(st): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let payload: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let name = payload.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let desc = payload.get("description").and_then(|v| v.as_str()).unwrap_or("");
    match profiles::save_custom_profile(&st.base_dir, name, desc) {
        Ok(prof) => axum::Json(json!({"ok": true, "profile": prof})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, axum::Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn api_profiles_apply(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(pid): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    match profiles::apply_profile(&st.base_dir, &pid) {
        Ok(mut res) => {
            res["ok"] = json!(true);
            axum::Json(res).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, axum::Json(json!({"error": e.to_string()}))).into_response(),
    }
}

async fn api_profiles_delete(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(pid): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let (ok, msg) = profiles::delete_custom_profile(&st.base_dir, &pid);
    if ok {
        axum::Json(json!({"ok": true, "message": msg})).into_response()
    } else if msg.contains("built-in") {
        (StatusCode::BAD_REQUEST, axum::Json(json!({"error": msg}))).into_response()
    } else {
        (StatusCode::NOT_FOUND, axum::Json(json!({"error": msg}))).into_response()
    }
}

async fn api_mcp_servers_get(State(st): State<AdminState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    axum::Json(json!({"servers": mcp_bridge::load_servers(&st.base_dir)})).into_response()
}

async fn api_mcp_servers_post(
    State(st): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_json"}))).into_response();
    };
    let clean = match mcp_bridge::validate_server_entry(&payload) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, axum::Json(json!({"error": e.to_string()}))).into_response(),
    };
    let sid = clean.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let mut list = mcp_bridge::load_servers(&st.base_dir);
    if let Some(existing) = list.iter_mut().find(|s| s.get("id").and_then(|v| v.as_str()) == Some(&sid)) {
        *existing = clean.clone();
    } else {
        list.push(clean.clone());
    }
    let _ = mcp_bridge::save_servers(&st.base_dir, &list);
    axum::Json(json!({"ok": true, "server": clean})).into_response()
}

async fn api_mcp_servers_delete(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(sid): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let mut list = mcp_bridge::load_servers(&st.base_dir);
    let before = list.len();
    list.retain(|s| s.get("id").and_then(|v| v.as_str()) != Some(&sid));
    if list.len() == before {
        return (StatusCode::NOT_FOUND, axum::Json(json!({"error": "not found"}))).into_response();
    }
    let _ = mcp_bridge::save_servers(&st.base_dir, &list);
    ToolRegistry::unregister_external_server(&sid);
    axum::Json(json!({"ok": true})).into_response()
}

async fn api_mcp_servers_toggle(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(sid): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let mut list = mcp_bridge::load_servers(&st.base_dir);
    let Some(srv) = list.iter_mut().find(|s| s.get("id").and_then(|v| v.as_str()) == Some(&sid)) else {
        return (StatusCode::NOT_FOUND, axum::Json(json!({"error": "not found"}))).into_response();
    };
    let next = !srv.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
    srv["enabled"] = json!(next);
    let ret = srv.clone();
    let _ = mcp_bridge::save_servers(&st.base_dir, &list);
    ToolRegistry::set_external_server_enabled(&sid, next);
    axum::Json(json!({"ok": true, "server": ret})).into_response()
}

async fn api_mcp_servers_test(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(sid): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let list = mcp_bridge::load_servers(&st.base_dir);
    let Some(srv) = list.into_iter().find(|s| s.get("id").and_then(|v| v.as_str()) == Some(&sid)) else {
        return (StatusCode::NOT_FOUND, axum::Json(json!({"error": "not found"}))).into_response();
    };
    let res = mcp_bridge::test_server_connection(&srv, Duration::from_secs(15)).await;
    axum::Json(res).into_response()
}

async fn api_logs_audit(
    State(st): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    let limit = q
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(200)
        .clamp(1, 2000);
    let needle = q.get("q").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let tool_f = q.get("tool").cloned().unwrap_or_default();
    let since = q.get("since").cloned().unwrap_or_default();
    let fmt = q.get("format").map(|s| s.as_str()).unwrap_or("json");

    let all = parse_audit_entries(&st.base_dir, limit);
    let mut tools_set: Vec<String> = Vec::new();
    let mut filtered = Vec::new();
    for e in all {
        let t = e.get("tool").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if !t.is_empty() && !tools_set.contains(&t) {
            tools_set.push(t.clone());
        }
        if !tool_f.is_empty() && t != tool_f {
            continue;
        }
        let ts = e.get("timestamp").and_then(|v| v.as_str()).unwrap_or("");
        if !since.is_empty() && ts < since.as_str() {
            continue;
        }
        let det = e.get("detail").and_then(|v| v.as_str()).unwrap_or("");
        if !needle.is_empty()
            && !t.to_ascii_lowercase().contains(&needle)
            && !det.to_ascii_lowercase().contains(&needle)
        {
            continue;
        }
        filtered.push(e);
    }
    tools_set.sort();

    if fmt == "csv" {
        let mut csv = String::from("timestamp,tool,detail\n");
        let esc = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
        for e in &filtered {
            csv.push_str(&format!(
                "{},{},{}\n",
                esc(e.get("timestamp").and_then(|v| v.as_str()).unwrap_or("")),
                esc(e.get("tool").and_then(|v| v.as_str()).unwrap_or("")),
                esc(e.get("detail").and_then(|v| v.as_str()).unwrap_or("")),
            ));
        }
        let mut resp = csv.into_response();
        resp.headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/csv; charset=utf-8"));
        resp.headers_mut().insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"actions-audit.csv\""),
        );
        return resp;
    }

    let count = filtered.len();
    axum::Json(json!({
        "entries": filtered,
        "tools": tools_set,
        "count": count,
    }))
    .into_response()
}

async fn api_logs_file(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(name): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    if !ALLOWED_LOG_FILES.contains(&name.as_str()) {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(json!({"error": "unknown_log_file", "allowed": ALLOWED_LOG_FILES})),
        )
            .into_response();
    }
    let lines_n = q
        .get("lines")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(150)
        .clamp(1, 2000);
    let txt = supervisor::tail_log_file(&security::logs_dir(&st.base_dir).join(&name), lines_n, 262_144);
    let lines: Vec<String> = txt
        .lines()
        .map(|l| security::sanitize_output(&st.base_dir, l))
        .collect();
    axum::Json(json!({"name": name, "lines": lines})).into_response()
}

async fn api_control_emergency(
    State(st): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    let payload: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
    let dry_run = payload.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
    if dry_run {
        return axum::Json(json!({
            "ok": true,
            "dry_run": true,
            "actions": [
                "revoke all OAuth 2.1 grants and clear registered clients",
                "rotate secret-token.txt",
                "stop MCP server, admin dashboard, and watchdog",
            ],
        }))
        .into_response();
    }
    let revoked = oauth::revoke_all_grants(&st.base_dir, true, "emergency_kill");
    let _ = lifecycle::rotate_token_file(&st.base_dir, false, true);
    let base_c = st.base_dir.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(250));
        let _ = lifecycle::stop_agent(&base_c);
    });
    axum::Json(json!({
        "ok": true,
        "message": format!("EMERGENCY KILL triggered: revoked {revoked} OAuth grant(s), rotated MCP token, stopping agent."),
    }))
    .into_response()
}

async fn api_control_action(
    State(st): State<AdminState>,
    headers: HeaderMap,
    AxPath(action): AxPath<String>,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, true) {
        return r;
    }
    match action.as_str() {
        "restart_mcp" => {
            let pid_txt = fs::read_to_string(security::logs_dir(&st.base_dir).join("server.pid"))
                .unwrap_or_default();
            let pid: u32 = pid_txt.trim().parse().unwrap_or(0);
            if pid == 0 || !platform::pid_exists(pid) {
                return (
                    StatusCode::CONFLICT,
                    axum::Json(json!({"error": "server_not_running", "message": "MCP server PID not found or not running."})),
                )
                    .into_response();
            }
            let base_c = st.base_dir.clone();
            std::thread::spawn(move || {
                watchdog::graceful_stop_process(&base_c, pid, 8);
            });
            axum::Json(json!({
                "ok": true,
                "action": "restart_mcp",
                "server_pid": pid,
                "message": "Graceful MCP stop sentinel sent; watchdog will respawn MCP without touching tunnel.",
            }))
            .into_response()
        }
        "start" | "restart" => {
            let base_c = st.base_dir.clone();
            std::thread::spawn(move || {
                let _ = lifecycle::start_agent(&base_c);
            });
            axum::Json(json!({"ok": true, "action": action, "message": format!("Agent {action} initiated.")})).into_response()
        }
        "stop" => {
            let base_c = st.base_dir.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                let _ = lifecycle::stop_agent(&base_c);
            });
            axum::Json(json!({"ok": true, "action": "stop", "message": "Agent stop initiated."})).into_response()
        }
        _ => (StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_action"}))).into_response(),
    }
}

async fn api_events(
    State(st): State<AdminState>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_auth(&st.base_dir, &headers, false) {
        return r;
    }
    let init_offset = fs::metadata(security::action_log_path(&st.base_dir))
        .map(|m| m.len())
        .unwrap_or(0);
    let stream_state = (st.base_dir.clone(), st.port, 0u64, init_offset, 0u64);
    let s = Box::pin(stream::unfold(stream_state, |(base, port, tick, mut offset, _)| async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let mut out: Vec<Result<Event, Infallible>> = Vec::new();
            if tick % 3 == 0 {
                let status = build_status_payload(&base, port, false).await;
                out.push(Ok(Event::default().event("status").data(status.to_string())));
                let sys = sample_system_with_history();
                out.push(Ok(Event::default().event("system").data(sys.to_string())));
            }
            if tick == 0 || tick % 5 == 0 {
                let items = security::list_approvals(&base);
                let pending = items
                    .iter()
                    .filter(|i| i.get("status").and_then(|v| v.as_str()) == Some("pending"))
                    .count();
                let payload = json!({"items": items, "pending_count": pending});
                out.push(Ok(Event::default().event("approvals").data(payload.to_string())));
            }
            let alog = security::action_log_path(&base);
            if let Ok(meta) = fs::metadata(&alog) {
                let len = meta.len();
                if len < offset {
                    offset = 0;
                }
                if len > offset
                    && let Ok(mut fh) = fs::File::open(&alog)
                    && fh.seek(SeekFrom::Start(offset)).is_ok()
                {
                    let mut buf = Vec::new();
                    if fh.read_to_end(&mut buf).is_ok() {
                        offset = len;
                        for line in String::from_utf8_lossy(&buf).lines() {
                            if line.trim().is_empty() {
                                continue;
                            }
                            let ev = if let Some(caps) = AUDIT_LINE_RE.captures(line) {
                                json!({
                                    "timestamp": caps[1].to_string(),
                                    "tool": caps[2].to_string(),
                                    "detail": security::sanitize_output(&base, &caps[3]),
                                })
                            } else {
                                json!({"timestamp": "", "tool": "log", "detail": security::sanitize_output(&base, line)})
                            };
                            out.push(Ok(Event::default().event("log").data(ev.to_string())));
                        }
                    }
                }
            }
            Some((stream::iter(out), (base, port, tick + 1, offset, 0)))
        }));
    let flat = futures::StreamExt::flatten(s);
    Sse::new(flat)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping"))
        .into_response()
}

pub fn build_admin_router(base_dir: Arc<PathBuf>, port: u16) -> Router {
    let st = AdminState { base_dir, port };
    Router::new()
        .route("/", get(index_handler))
        .route("/health", get(health_handler))
        .route("/static/{file}", get(static_handler))
        .route("/api/auth/info", get(api_auth_info))
        .route("/api/login", post(api_login))
        .route("/api/logout", post(api_logout))
        .route("/api/me", get(api_me))
        .route("/api/status", get(api_status))
        .route("/api/tunnel/status", get(api_tunnel_status))
        .route("/api/update/check", get(api_update_check))
        .route("/api/system", get(api_system))
        .route("/api/config", get(api_config_get).put(api_config_put))
        .route("/api/config/reset", post(api_config_reset))
        .route("/api/config/migration/status", get(api_migration_status))
        .route("/api/config/migration/consent", post(api_migration_consent))
        .route("/api/tools", get(api_tools_get))
        .route("/api/tools/policy", put(api_tools_policy_put))
        .route("/api/approvals", get(api_approvals_get))
        .route("/api/approvals/{id}", post(api_approvals_decide))
        .route("/api/undo", get(api_undo_get))
        .route("/api/undo/{id}", post(api_undo_restore))
        .route("/api/undo/{id}/diff", get(api_undo_diff))
        .route("/api/stats/tools", get(api_stats_tools))
        .route("/api/templates", get(api_templates_get).post(api_templates_post))
        .route("/api/templates/{id}", delete(api_templates_delete))
        .route("/api/templates/{id}/run", post(api_templates_run))
        .route("/api/totp/setup", post(api_totp_setup))
        .route("/api/totp/enable", post(api_totp_enable))
        .route("/api/totp/disable", post(api_totp_disable))
        .route("/api/oauth/grants", get(api_oauth_grants))
        .route("/api/oauth/grants/{id}", delete(api_oauth_revoke_grant))
        .route("/api/oauth/revoke-all", post(api_oauth_revoke_all))
        .route("/api/oauth/password", post(api_oauth_password))
        .route("/api/prompts", get(api_prompts_get).post(api_prompts_post))
        .route("/api/prompts/{id}", delete(api_prompts_delete))
        .route("/api/shots", get(api_shots_list))
        .route("/api/shots/{filename}", get(api_shots_get).delete(api_shots_delete))
        .route("/api/tasks", get(api_tasks_get).post(api_tasks_post))
        .route("/api/tasks/{id}", delete(api_tasks_delete))
        .route("/api/tasks/{id}/run", post(api_tasks_run))
        .route("/api/jobs", get(api_jobs_list))
        .route("/api/jobs/{id}", get(api_jobs_get))
        .route("/api/jobs/{id}/stop", post(api_jobs_stop))
        .route("/api/memory", get(api_memory_get).put(api_memory_put))
        .route("/api/agent-rules", get(api_agent_rules_get).put(api_agent_rules_put))
        .route("/api/agent-rules/preset", post(api_agent_rules_preset))
        .route("/api/commands/recent", get(api_commands_recent))
        .route("/api/commands/rerun", post(api_commands_rerun))
        .route("/api/export/obsidian", post(api_export_obsidian))
        .route("/api/autostart", get(api_autostart_get).post(api_autostart_post))
        .route("/api/apps/open", get(api_apps_open))
        .route("/api/profiles", get(api_profiles_get).post(api_profiles_post))
        .route("/api/profiles/{id}/apply", post(api_profiles_apply))
        .route("/api/profiles/{id}", delete(api_profiles_delete))
        .route("/api/mcp-servers", get(api_mcp_servers_get).post(api_mcp_servers_post))
        .route("/api/mcp-servers/{id}", delete(api_mcp_servers_delete))
        .route("/api/mcp-servers/{id}/toggle", post(api_mcp_servers_toggle))
        .route("/api/mcp-servers/{id}/test", post(api_mcp_servers_test))
        .route("/api/logs/audit", get(api_logs_audit))
        .route("/api/logs/{name}", get(api_logs_file))
        .route("/api/control/emergency", post(api_control_emergency))
        .route("/api/control/{action}", post(api_control_action))
        .route("/api/events", get(api_events))
        .with_state(st)
        .layer(middleware::from_fn(security_headers_mw))
}

pub async fn run_admin_server(base_dir: PathBuf, port: Option<u16>) -> Result<()> {
    let cfg_val = config::load_from(&base_dir, true);
    let srv_port = config::get_i64(&cfg_val, "server.port", 8767) as u16;
    let adm_port = port.unwrap_or_else(|| config::get_i64(&cfg_val, "admin.port", 8768) as u16);
    if adm_port == srv_port {
        anyhow::bail!("Admin port ({adm_port}) cannot equal MCP server port ({srv_port}).");
    }
    let logs = security::logs_dir(&base_dir);
    let _ = fs::create_dir_all(&logs);
    let _ = fs::write(logs.join("admin.pid"), std::process::id().to_string());

    let app = build_admin_router(Arc::new(base_dir.clone()), adm_port);
    let addr: SocketAddr = format!("127.0.0.1:{adm_port}").parse()?;
    let listener = TcpListener::bind(addr).await?;
    eprintln!(
        "[{}] Admin Dashboard listening on http://{addr}",
        security::iso_now()
    );
    let res = axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
    let _ = fs::remove_file(logs.join("admin.pid"));
    res?;
    Ok(())
}

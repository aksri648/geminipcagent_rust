use crate::config;
use crate::file_io;
use crate::platform;
use crate::security;
use anyhow::{Result, bail};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use parking_lot::Mutex;
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::SystemTime;
use url::Url;

pub const AUTH_CODE_TTL_SECONDS: f64 = 60.0;
pub const LOGIN_NONCE_TTL_SECONDS: f64 = 600.0;
pub const MAX_REGISTERED_CLIENTS: usize = 50;
pub const LOGIN_MAX_FAILS: usize = 5;
pub const LOGIN_WINDOW_SECONDS: f64 = 300.0;
pub const DCR_MAX_PER_HOUR: usize = 20;
pub const PBKDF2_ITERATIONS: u32 = 310_000;
pub const CSRF_COOKIE_NAME: &str = "gpa_oauth_csrf";
pub const DEFAULT_SCOPE: &str = "mcp:tools";

pub const DEFAULT_GOOGLE_REDIRECT_HOSTS: &[&str] = &[
    "oauth-redirect.googleusercontent.com",
    "oauth-redirect-sandbox.googleusercontent.com",
    "oauth-redirect-test.googleusercontent.com",
];

pub const OAUTH_PUBLIC_PATHS: &[&str] = &[
    "/health",
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-protected-resource/mcp",
    "/.well-known/oauth-authorization-server",
    "/.well-known/oauth-authorization-server/mcp",
    "/.well-known/openid-configuration",
    "/oauth/register",
    "/oauth/authorize",
    "/oauth/token",
    "/oauth/revoke",
];

static CODE_CHALLENGE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9\-_]{43,128}$").unwrap());
static CODE_VERIFIER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9\-._~]{43,128}$").unwrap());

#[derive(Default)]
struct OAuthRuntimeState {
    auth_codes: HashMap<String, Value>,
    login_nonces: HashMap<String, (f64, String)>,
    login_fails: HashMap<String, VecDeque<f64>>,
    dcr_hits: HashMap<String, VecDeque<f64>>,
    refresh_grace_cache: HashMap<String, (f64, String, String, String, f64, Value)>, // (grace_exp, client_id, grant_id, next_rt_hash, at_exp, payload)
    store_sig: Option<(Option<SystemTime>, u64)>,
    store_cache: Option<Value>,
}

static OAUTH_RT: LazyLock<Mutex<OAuthRuntimeState>> =
    LazyLock::new(|| Mutex::new(OAuthRuntimeState::default()));

#[derive(Clone)]
pub struct OAuthCtx {
    pub base_dir: Arc<PathBuf>,
}

pub fn store_file(base: &Path) -> PathBuf {
    base.join("oauth_store.json")
}

pub fn password_file(base: &Path) -> PathBuf {
    base.join("oauth-password.txt")
}

fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

fn rand_urlsafe(n_bytes: usize) -> String {
    let mut buf = vec![0u8; n_bytes];
    rand::rng().fill_bytes(&mut buf);
    B64URL.encode(&buf)
}

fn empty_store() -> Value {
    json!({
        "version": 1,
        "clients": {},
        "grants": {},
        "access_tokens": {},
        "refresh_tokens": {},
    })
}

pub fn load_store(base: &Path) -> Value {
    let p = store_file(base);
    let sig = fs::metadata(&p)
        .ok()
        .map(|m| (m.modified().ok(), m.len()));
    {
        let rt = OAUTH_RT.lock();
        if sig.is_some() && rt.store_sig == sig
            && let Some(ref cached) = rt.store_cache
        {
            return cached.clone();
        }
    }
    let val = security::read_json_retry(&p, empty_store());
    let store = if val.is_object() { val } else { empty_store() };
    let mut rt = OAUTH_RT.lock();
    rt.store_sig = sig;
    rt.store_cache = Some(store.clone());
    store
}

pub fn save_store(base: &Path, store: &Value) -> Result<()> {
    let p = store_file(base);
    security::write_json_atomic(&p, store)?;
    let _ = platform::restrict_file_permissions(&p);
    let sig = fs::metadata(&p)
        .ok()
        .map(|m| (m.modified().ok(), m.len()));
    let mut rt = OAUTH_RT.lock();
    rt.store_sig = sig;
    rt.store_cache = Some(store.clone());
    Ok(())
}

pub fn hash_password(password: &str) -> String {
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let mut dk = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut dk);
    format!(
        "pbkdf2_sha256${PBKDF2_ITERATIONS}${}${}",
        B64.encode(salt),
        B64.encode(dk)
    )
}

pub fn verify_pbkdf2(stored: &str, candidate: &str) -> bool {
    let parts: Vec<&str> = stored.trim().split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2_sha256" {
        return false;
    }
    let Ok(iters) = parts[1].parse::<u32>() else {
        return false;
    };
    if iters < 10_000 {
        return false;
    }
    let Ok(salt) = B64.decode(parts[2]) else {
        return false;
    };
    let Ok(expected) = B64.decode(parts[3]) else {
        return false;
    };
    let mut derived = vec![0u8; expected.len()];
    pbkdf2_hmac::<Sha256>(candidate.as_bytes(), &salt, iters, &mut derived);
    let exp_hex = hex::encode(&expected);
    let der_hex = hex::encode(&derived);
    security::constant_time_eq(&exp_hex, &der_hex)
}

pub fn custom_password_set(base: &Path) -> bool {
    fs::read_to_string(password_file(base))
        .map(|s| s.trim().starts_with("pbkdf2_sha256$"))
        .unwrap_or(false)
}

pub fn set_password(base: &Path, password: &str) -> Result<()> {
    if password.chars().count() < 8 {
        bail!("OAuth password must be at least 8 characters long.");
    }
    let p = password_file(base);
    file_io::atomic_write_text(&p, &format!("{}\n", hash_password(password)), "utf-8", false, true, Some("\n"), None)?;
    let _ = platform::restrict_file_permissions(&p);
    security::audit_log(base, "oauth_password_set", "custom PBKDF2 password configured");
    Ok(())
}

pub fn clear_password(base: &Path) -> bool {
    let p = password_file(base);
    if p.is_file() {
        let _ = fs::remove_file(p);
        security::audit_log(base, "oauth_password_cleared", "reverted to admin-token fallback");
        true
    } else {
        false
    }
}

pub fn verify_login_credential(base: &Path, candidate: &str) -> bool {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Ok(stored) = fs::read_to_string(password_file(base))
        && stored.trim().starts_with("pbkdf2_sha256$")
    {
        return verify_pbkdf2(stored.trim(), candidate);
    }
    let cfg_val = config::load_from(base, false);
    let admin_file = config::get_str(&cfg_val, "admin.token_file", "admin-token.txt");
    let admin_tok = config::read_token_file(base, &admin_file);
    if admin_tok.is_empty() {
        return false;
    }
    security::constant_time_eq(trimmed, &admin_tok)
}

pub fn is_totp_required(base: &Path) -> bool {
    let cfg_val = config::load_from(base, false);
    config::get_bool(&cfg_val, "admin.totp", false) && !security::load_totp_secret(base).is_empty()
}

pub fn resolve_public_base_url(base: &Path, headers: Option<&HeaderMap>) -> String {
    let cfg_val = config::load_from(base, false);
    let configured = config::get_str(&cfg_val, "auth.public_base_url", "");
    if configured.starts_with("http://") || configured.starts_with("https://") {
        return configured.trim_end_matches('/').to_string();
    }
    if let Some(h) = headers {
        let fwd_host = h
            .get("x-forwarded-host")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(|s| s.trim());
        let host = fwd_host
            .or_else(|| h.get(header::HOST).and_then(|v| v.to_str().ok()).map(|s| s.trim()));
        if let Some(host_val) = host
            && !host_val.is_empty()
        {
            let fwd_proto = h
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .map(|s| s.trim().to_ascii_lowercase());
            let hostname_only = host_val.split(':').next().unwrap_or(host_val).to_ascii_lowercase();
            let proto = if hostname_only.ends_with(".ts.net")
                || hostname_only.ends_with(".trycloudflare.com")
            {
                "https"
            } else if let Some(ref p) = fwd_proto
                && (p == "http" || p == "https")
            {
                p.as_str()
            } else {
                "http"
            };
            return format!("{proto}://{host_val}");
        }
    }
    let port = config::get_i64(&cfg_val, "server.port", 8767);
    format!("http://127.0.0.1:{port}")
}

fn resource_matches(candidate: &str, base_url: &str) -> bool {
    let c = candidate.trim().trim_end_matches('/');
    if c.is_empty() {
        return true;
    }
    let b = base_url.trim().trim_end_matches('/');
    c == b || c == format!("{b}/mcp")
}

pub fn is_redirect_uri_allowed(base: &Path, uri: &str) -> bool {
    if uri.is_empty() || uri.len() > 2048 {
        return false;
    }
    let Ok(parsed) = Url::parse(uri) else {
        return false;
    };
    if parsed.fragment().is_some() || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    let Some(host) = parsed.host_str().map(|s| s.to_ascii_lowercase()) else {
        return false;
    };
    if host == "127.0.0.1" || host == "localhost" {
        return scheme == "http" || scheme == "https";
    }
    if DEFAULT_GOOGLE_REDIRECT_HOSTS.contains(&host.as_str()) {
        return scheme == "https"
            && (parsed.path().starts_with("/r/") || parsed.path().starts_with("/a/"));
    }
    let cfg_val = config::load_from(base, false);
    if let Some(arr) = cfg_val
        .pointer("/auth/oauth_allowed_redirect_hosts")
        .and_then(|v| v.as_array())
        && arr
            .iter()
            .filter_map(|v| v.as_str())
            .any(|allowed| allowed.eq_ignore_ascii_case(&host))
    {
        return scheme == "https";
    }
    false
}

fn revoke_grant_in_store(store: &mut Value, grant_id: &str, reason: &str) -> bool {
    let now = security::iso_now();
    let Some(g) = store
        .pointer_mut(&format!("/grants/{grant_id}"))
        .and_then(|v| v.as_object_mut())
    else {
        return false;
    };
    if g.get("revoked").and_then(|v| v.as_bool()).unwrap_or(false) {
        return false;
    }
    g.insert("revoked".to_string(), json!(true));
    g.insert("revoked_at".to_string(), json!(now));
    g.insert("revoked_reason".to_string(), json!(reason));
    for bucket in ["access_tokens", "refresh_tokens"] {
        if let Some(map) = store.get_mut(bucket).and_then(|v| v.as_object_mut()) {
            for rec in map.values_mut() {
                if rec.get("grant_id").and_then(|v| v.as_str()) == Some(grant_id) {
                    rec["revoked"] = json!(true);
                }
            }
        }
    }
    true
}

pub fn verify_access_token(base: &Path, token: &str, expected_base_url: &str) -> Option<Value> {
    if token.len() < 16 {
        return None;
    }
    let h = sha256_hex(token);
    let mut store = load_store(base);
    let mut rec = store.pointer(&format!("/access_tokens/{h}")).cloned();
    if rec.is_none() {
        // Force fresh read once for multi-process sync
        OAUTH_RT.lock().store_sig = None;
        store = load_store(base);
        rec = store.pointer(&format!("/access_tokens/{h}")).cloned();
    }
    let rec = rec?;
    if rec.get("revoked").and_then(|v| v.as_bool()).unwrap_or(false) {
        return None;
    }
    let exp = rec.get("expires_at").and_then(|v| v.as_f64()).unwrap_or(0.0);
    if exp <= security::now_secs() {
        return None;
    }
    let grant_id = rec.get("grant_id").and_then(|v| v.as_str())?;
    let grant = store.pointer(&format!("/grants/{grant_id}"))?;
    if grant.get("revoked").and_then(|v| v.as_bool()).unwrap_or(false) {
        return None;
    }
    let res = rec.get("resource").and_then(|v| v.as_str()).unwrap_or("");
    if !resource_matches(res, expected_base_url) {
        return None;
    }
    Some(json!({
        "grant_id": grant_id,
        "client_id": rec.get("client_id").cloned().unwrap_or(Value::Null),
        "scope": rec.get("scope").cloned().unwrap_or(json!(DEFAULT_SCOPE)),
        "resource": res,
    }))
}

pub fn list_grants_summary(base: &Path) -> Value {
    let cfg_val = config::load_from(base, false);
    let store = load_store(base);
    let now = security::now_secs();
    let at_map = store.get("access_tokens").and_then(|v| v.as_object());
    let rt_map = store.get("refresh_tokens").and_then(|v| v.as_object());

    let mut grants = Vec::new();
    if let Some(gmap) = store.get("grants").and_then(|v| v.as_object()) {
        for (gid, g) in gmap {
            let active_at = at_map
                .map(|m| {
                    m.values()
                        .filter(|r| {
                            r.get("grant_id").and_then(|v| v.as_str()) == Some(gid.as_str())
                                && !r.get("revoked").and_then(|v| v.as_bool()).unwrap_or(false)
                                && r.get("expires_at").and_then(|v| v.as_f64()).unwrap_or(0.0) > now
                        })
                        .count()
                })
                .unwrap_or(0);
            let active_rt = rt_map
                .map(|m| {
                    m.values()
                        .filter(|r| {
                            r.get("grant_id").and_then(|v| v.as_str()) == Some(gid.as_str())
                                && !r.get("revoked").and_then(|v| v.as_bool()).unwrap_or(false)
                                && !r.get("used").and_then(|v| v.as_bool()).unwrap_or(false)
                                && r.get("expires_at").and_then(|v| v.as_f64()).unwrap_or(0.0) > now
                        })
                        .count()
                })
                .unwrap_or(0);
            grants.push(json!({
                "grant_id": gid,
                "client_id": g.get("client_id").cloned().unwrap_or(Value::Null),
                "client_name": g.get("client_name").cloned().unwrap_or(Value::Null),
                "scope": g.get("scope").cloned().unwrap_or(json!(DEFAULT_SCOPE)),
                "resource": g.get("resource").cloned().unwrap_or(json!("")),
                "created_at": g.get("created_at").cloned().unwrap_or(Value::Null),
                "last_used_at": g.get("last_used_at").cloned().unwrap_or(Value::Null),
                "revoked": g.get("revoked").and_then(|v| v.as_bool()).unwrap_or(false),
                "revoked_at": g.get("revoked_at").cloned().unwrap_or(Value::Null),
                "revoked_reason": g.get("revoked_reason").cloned().unwrap_or(Value::Null),
                "active_access_tokens": active_at,
                "active_refresh_tokens": active_rt,
            }));
        }
    }

    let mut clients = Vec::new();
    if let Some(cmap) = store.get("clients").and_then(|v| v.as_object()) {
        for (cid, c) in cmap {
            clients.push(json!({
                "client_id": cid,
                "client_name": c.get("client_name").cloned().unwrap_or(Value::Null),
                "redirect_uris": c.get("redirect_uris").cloned().unwrap_or(json!([])),
                "token_endpoint_auth_method": c.get("token_endpoint_auth_method").cloned().unwrap_or(json!("none")),
                "created_at": c.get("created_at").cloned().unwrap_or(Value::Null),
            }));
        }
    }

    json!({
        "auth_mode": config::get_str(&cfg_val, "auth.mode", "oauth"),
        "custom_password_set": custom_password_set(base),
        "totp_required": is_totp_required(base),
        "grants": grants,
        "clients": clients,
    })
}

pub fn revoke_grant(base: &Path, grant_id: &str, reason: &str) -> bool {
    let mut store = load_store(base);
    let ok = revoke_grant_in_store(&mut store, grant_id, reason);
    if ok {
        let _ = save_store(base, &store);
        OAUTH_RT
            .lock()
            .refresh_grace_cache
            .retain(|_, (_, _, gid, _, _, _)| gid != grant_id);
        security::audit_log(
            base,
            "oauth_grant_revoked",
            &format!("grant_id={grant_id} reason={reason}"),
        );
    }
    ok
}

pub fn revoke_all_grants(base: &Path, clear_clients: bool, reason: &str) -> usize {
    let mut store = load_store(base);
    let gids: Vec<String> = store
        .get("grants")
        .and_then(|v| v.as_object())
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    let mut revoked = 0;
    for gid in gids {
        if revoke_grant_in_store(&mut store, &gid, reason) {
            revoked += 1;
        }
    }
    if clear_clients {
        store["clients"] = json!({});
    }
    let _ = save_store(base, &store);
    let mut rt = OAUTH_RT.lock();
    rt.auth_codes.clear();
    rt.refresh_grace_cache.clear();
    drop(rt);
    security::audit_log(
        base,
        "oauth_revoke_all",
        &format!("revoked={revoked} clear_clients={clear_clients} reason={reason}"),
    );
    revoked
}

fn no_store_json(status: StatusCode, body: Value) -> Response {
    let mut resp = (status, axum::Json(body)).into_response();
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn consent_response(status: StatusCode, html: String, cookie: Option<String>) -> Response {
    let mut resp = (status, Html(html)).into_response();
    let h = resp.headers_mut();
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if let Some(ck) = cookie
        && let Ok(hv) = HeaderValue::from_str(&ck)
    {
        h.append(header::SET_COOKIE, hv);
    }
    resp
}

fn render_error_page(title: &str, detail: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset='utf-8'><title>{}</title>\
<style>body{{font-family:system-ui,sans-serif;background:#0b0f1a;color:#f1f5f9;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}}\
.card{{background:#182238;border:1px solid #24314d;border-radius:16px;padding:28px;max-width:440px;width:90%}}h1{{font-size:1.2rem;margin:0 0 8px;color:#f87171}}p{{color:#cbd5e1;font-size:.92rem}}</style>\
</head><body><div class='card'><h1>{}</h1><p>{}</p></div></body></html>",
        html_escape(title),
        html_escape(title),
        html_escape(detail)
    )
}

#[allow(clippy::too_many_arguments)]
fn render_consent_page(
    base: &Path,
    node_name: &str,
    client_name: &str,
    client_id: &str,
    redirect_host: &str,
    scope: &str,
    csrf_token: &str,
    error_msg: Option<&str>,
    query_params: &HashMap<String, String>,
) -> String {
    let cfg_val = config::load_from(base, false);
    let mode = config::get_str(&cfg_val, "security.access_scope.mode", "project");
    let projects: Vec<String> = cfg_val
        .pointer("/security/access_scope/allowed_projects")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let pw_label = if custom_password_set(base) {
        "OAuth Password"
    } else {
        "Admin Token (from admin-token.txt)"
    };
    let totp_html = if is_totp_required(base) {
        "<label>TOTP Code (6 digits)<input type='text' name='totp_code' inputmode='numeric' pattern='[0-9]{6}' maxlength='6' required></label>"
    } else {
        ""
    };
    let err_html = error_msg
        .map(|m| format!("<div class='err'>{}</div>", html_escape(m)))
        .unwrap_or_default();
    let mut hidden = String::new();
    for k in [
        "client_id",
        "redirect_uri",
        "response_type",
        "scope",
        "state",
        "code_challenge",
        "code_challenge_method",
        "resource",
    ] {
        if let Some(v) = query_params.get(k) {
            hidden.push_str(&format!(
                "<input type='hidden' name='{}' value='{}'>",
                html_escape(k),
                html_escape(v)
            ));
        }
    }
    let scope_summary = format!("{mode}: {}", if projects.is_empty() { "(none)".to_string() } else { projects.join(", ") });
    format!(
        "<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>\
<title>Authorize {node}</title>\
<style>body{{font-family:system-ui,sans-serif;background:#0b0f1a;color:#f1f5f9;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px}}\
.card{{background:#182238;border:1px solid #24314d;border-radius:20px;padding:28px;max-width:440px;width:100%;box-shadow:0 12px 32px rgba(0,0,0,.45)}}\
h1{{font-size:1.25rem;margin:0 0 6px}}p,.meta{{color:#94a3b8;font-size:.86rem}}.meta{{background:#0e1525;border:1px solid #24314d;border-radius:10px;padding:12px;margin:14px 0;line-height:1.5}}\
label{{display:block;font-size:.84rem;color:#cbd5e1;margin-top:12px}}input{{width:100%;box-sizing:border-box;margin-top:6px;padding:10px 12px;border-radius:10px;border:1px solid #2d3b59;background:#0e1525;color:#f1f5f9;font-size:.95rem}}\
.btns{{display:flex;gap:10px;margin-top:20px}}button{{flex:1;padding:11px;border-radius:10px;border:0;font-weight:600;cursor:pointer;font-size:.92rem}}\
.deny{{background:#1e2942;color:#cbd5e1}}.ok{{background:linear-gradient(90deg,#4285f4,#6e63f5,#d96570);color:#fff}}\
.err{{background:#2f151d;border:1px solid #f87171;color:#fca5a5;border-radius:10px;padding:10px;margin:12px 0;font-size:.86rem}}</style></head>\
<body><div class='card'><h1>Authorize Access</h1><p><strong>{cname}</strong> wants to connect to <strong>{node}</strong>.</p>\
<div class='meta'>Client ID: {cid}<br>Redirect Host: {rhost}<br>Scope: {sc}<br>Access Scope: {ss}</div>\
{err_html}<form method='post' action='/oauth/authorize'><input type='hidden' name='csrf_token' value='{csrf}'>{hidden}\
<label>{pw_label}<input type='password' name='password' required autofocus></label>{totp_html}\
<div class='btns'><button class='deny' type='submit' name='decision' value='deny' formnovalidate>Deny</button>\
<button class='ok' type='submit' name='decision' value='approve'>Approve</button></div></form></div></body></html>",
        node = html_escape(node_name),
        cname = html_escape(client_name),
        cid = html_escape(client_id),
        rhost = html_escape(redirect_host),
        sc = html_escape(scope),
        ss = html_escape(&scope_summary),
        csrf = html_escape(csrf_token),
    )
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

fn build_redirect_with_params(uri: &str, params: &[(&str, &str)]) -> String {
    if let Ok(mut u) = Url::parse(uri) {
        {
            let mut qp = u.query_pairs_mut();
            for (k, v) in params {
                qp.append_pair(k, v);
            }
        }
        u.to_string()
    } else {
        uri.to_string()
    }
}

async fn protected_resource_meta(
    State(ctx): State<OAuthCtx>,
    headers: HeaderMap,
) -> Response {
    let base_url = resolve_public_base_url(&ctx.base_dir, Some(&headers));
    let cfg_val = config::load_from(&ctx.base_dir, false);
    no_store_json(
        StatusCode::OK,
        json!({
            "resource": format!("{base_url}/mcp"),
            "authorization_servers": [base_url],
            "bearer_methods_supported": ["header"],
            "scopes_supported": [DEFAULT_SCOPE],
            "resource_name": config::get_node_name(&cfg_val),
        }),
    )
}

async fn auth_server_meta(State(ctx): State<OAuthCtx>, headers: HeaderMap) -> Response {
    let base_url = resolve_public_base_url(&ctx.base_dir, Some(&headers));
    no_store_json(
        StatusCode::OK,
        json!({
            "issuer": base_url,
            "authorization_endpoint": format!("{base_url}/oauth/authorize"),
            "token_endpoint": format!("{base_url}/oauth/token"),
            "registration_endpoint": format!("{base_url}/oauth/register"),
            "revocation_endpoint": format!("{base_url}/oauth/revoke"),
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": [DEFAULT_SCOPE],
            "authorization_response_iss_parameter_supported": true,
        }),
    )
}

async fn oauth_register(
    State(ctx): State<OAuthCtx>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = client_ip(&headers);
    let now = security::now_secs();
    {
        let mut rt = OAUTH_RT.lock();
        let dq = rt.dcr_hits.entry(ip.clone()).or_default();
        while let Some(&t) = dq.front() {
            if now - t > 3600.0 {
                dq.pop_front();
            } else {
                break;
            }
        }
        if dq.len() >= DCR_MAX_PER_HOUR {
            return no_store_json(
                StatusCode::TOO_MANY_REQUESTS,
                json!({"error": "invalid_client_metadata", "error_description": "Dynamic client registration rate limit exceeded"}),
            );
        }
    }

    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_client_metadata", "error_description": "Invalid JSON body"}),
        );
    };
    let Some(obj) = payload.as_object() else {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_client_metadata", "error_description": "Payload must be a JSON object"}),
        );
    };
    let Some(uris_val) = obj.get("redirect_uris").and_then(|v| v.as_array()) else {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_redirect_uri", "error_description": "redirect_uris must be a non-empty array"}),
        );
    };
    if uris_val.is_empty() || uris_val.len() > 10 {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_redirect_uri", "error_description": "redirect_uris must contain 1..10 entries"}),
        );
    }
    let mut redirect_uris = Vec::new();
    for u in uris_val {
        let Some(us) = u.as_str() else {
            return no_store_json(
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_redirect_uri"}),
            );
        };
        if !is_redirect_uri_allowed(&ctx.base_dir, us) {
            return no_store_json(
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_redirect_uri", "error_description": format!("Redirect URI not allowed: {us}")}),
            );
        }
        redirect_uris.push(us.to_string());
    }

    let auth_method = obj
        .get("token_endpoint_auth_method")
        .and_then(|v| v.as_str())
        .unwrap_or("none");
    if !matches!(auth_method, "none" | "client_secret_post" | "client_secret_basic") {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_client_metadata", "error_description": "Unsupported token_endpoint_auth_method"}),
        );
    }

    let mut grant_types: Vec<String> = obj
        .get("grant_types")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_else(|| vec!["authorization_code".to_string(), "refresh_token".to_string()]);
    if !grant_types
        .iter()
        .all(|g| g == "authorization_code" || g == "refresh_token")
    {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_client_metadata", "error_description": "Unsupported grant_type"}),
        );
    }
    if !grant_types.iter().any(|g| g == "authorization_code") {
        grant_types.insert(0, "authorization_code".to_string());
    }

    let resp_types: Vec<String> = obj
        .get("response_types")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_else(|| vec!["code".to_string()]);
    if !resp_types.iter().all(|r| r == "code") {
        return no_store_json(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_client_metadata", "error_description": "Only response_type=code is supported"}),
        );
    }

    let client_name: String = obj
        .get("client_name")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("MCP Client")
        .chars()
        .take(80)
        .collect();

    let mut store = load_store(&ctx.base_dir);
    if let Some(clients) = store.get_mut("clients").and_then(|v| v.as_object_mut())
        && clients.len() >= MAX_REGISTERED_CLIENTS
    {
        let active_cids: Vec<String> = store
            .get("grants")
            .and_then(|v| v.as_object())
            .map(|gm| {
                gm.values()
                    .filter(|g| !g.get("revoked").and_then(|v| v.as_bool()).unwrap_or(false))
                    .filter_map(|g| g.get("client_id").and_then(|v| v.as_str()).map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(clients_m) = store.get_mut("clients").and_then(|v| v.as_object_mut()) {
            let mut prunable: Vec<(i64, String)> = clients_m
                .iter()
                .filter(|(cid, _)| !active_cids.contains(cid))
                .map(|(cid, c)| {
                    (
                        c.get("client_id_issued_at").and_then(|v| v.as_i64()).unwrap_or(0),
                        cid.clone(),
                    )
                })
                .collect();
            prunable.sort();
            for (_, old_cid) in prunable {
                clients_m.remove(&old_cid);
                if clients_m.len() < MAX_REGISTERED_CLIENTS {
                    break;
                }
            }
            if clients_m.len() >= MAX_REGISTERED_CLIENTS {
                return no_store_json(
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({"error": "invalid_client_metadata", "error_description": "Maximum registered clients reached"}),
                );
            }
        }
    }

    let client_id = format!("gpa_cli_{}", rand_urlsafe(18));
    let client_secret = if auth_method != "none" {
        Some(format!("gpa_cs_{}", rand_urlsafe(32)))
    } else {
        None
    };
    let secret_hash = client_secret.as_deref().map(sha256_hex).unwrap_or_default();
    let issued_at = now as i64;
    store["clients"][&client_id] = json!({
        "client_id": client_id,
        "client_name": client_name,
        "redirect_uris": redirect_uris,
        "grant_types": grant_types,
        "response_types": ["code"],
        "token_endpoint_auth_method": auth_method,
        "client_secret_hash": secret_hash,
        "scope": DEFAULT_SCOPE,
        "client_id_issued_at": issued_at,
        "created_at": security::iso_now(),
    });
    let _ = save_store(&ctx.base_dir, &store);
    OAUTH_RT.lock().dcr_hits.entry(ip).or_default().push_back(now);

    let mut resp_body = json!({
        "client_id": client_id,
        "client_id_issued_at": issued_at,
        "client_name": client_name,
        "redirect_uris": redirect_uris,
        "grant_types": grant_types,
        "response_types": ["code"],
        "token_endpoint_auth_method": auth_method,
        "scope": DEFAULT_SCOPE,
    });
    if let Some(sec) = client_secret {
        resp_body["client_secret"] = json!(sec);
        resp_body["client_secret_expires_at"] = json!(0);
    }
    no_store_json(StatusCode::CREATED, resp_body)
}

fn validate_authorize_pre(
    base: &Path,
    params: &HashMap<String, String>,
) -> Result<(String, String, String), Response> {
    let client_id = params.get("client_id").map(|s| s.as_str()).unwrap_or("");
    let redirect_uri = params.get("redirect_uri").map(|s| s.as_str()).unwrap_or("");
    let store = load_store(base);
    let Some(client) = store.pointer(&format!("/clients/{client_id}")) else {
        return Err(consent_response(
            StatusCode::BAD_REQUEST,
            render_error_page("Invalid Client", "Unknown client_id."),
            None,
        ));
    };
    let reg_uris = client
        .get("redirect_uris")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if !reg_uris.iter().any(|u| u.as_str() == Some(redirect_uri)) {
        return Err(consent_response(
            StatusCode::BAD_REQUEST,
            render_error_page("Invalid Redirect URI", "redirect_uri is not registered for this client."),
            None,
        ));
    }
    if !is_redirect_uri_allowed(base, redirect_uri) {
        return Err(consent_response(
            StatusCode::BAD_REQUEST,
            render_error_page("Blocked Redirect URI", "redirect_uri is not permitted by allowlist."),
            None,
        ));
    }
    let cname = client
        .get("client_name")
        .and_then(|v| v.as_str())
        .unwrap_or("MCP Client")
        .to_string();
    Ok((client_id.to_string(), redirect_uri.to_string(), cname))
}

async fn oauth_authorize_get(
    State(ctx): State<OAuthCtx>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let (client_id, redirect_uri, client_name) = match validate_authorize_pre(&ctx.base_dir, &params)
    {
        Ok(x) => x,
        Err(resp) => return resp,
    };
    let issuer = resolve_public_base_url(&ctx.base_dir, Some(&headers));
    let state = params.get("state").map(|s| s.as_str()).unwrap_or("");
    let redir_err = |code: &str, desc: &str| {
        let mut qp = vec![("error", code), ("error_description", desc), ("iss", issuer.as_str())];
        if !state.is_empty() {
            qp.push(("state", state));
        }
        Redirect::to(&build_redirect_with_params(&redirect_uri, &qp)).into_response()
    };

    if params.get("response_type").map(|s| s.as_str()).unwrap_or("") != "code" {
        return redir_err("unsupported_response_type", "Only response_type=code is supported");
    }
    let cc = params.get("code_challenge").map(|s| s.as_str()).unwrap_or("");
    let ccm = params
        .get("code_challenge_method")
        .map(|s| s.as_str())
        .unwrap_or("");
    if ccm != "S256" || !CODE_CHALLENGE_RE.is_match(cc) {
        return redir_err("invalid_request", "Valid PKCE S256 code_challenge required");
    }
    let res = params.get("resource").map(|s| s.as_str()).unwrap_or("");
    if !resource_matches(res, &issuer) {
        return redir_err("invalid_target", "resource parameter does not match server");
    }

    let nonce = rand_urlsafe(24);
    OAUTH_RT.lock().login_nonces.insert(
        nonce.clone(),
        (security::now_secs() + LOGIN_NONCE_TTL_SECONDS, client_id.clone()),
    );
    let secure_flag = if issuer.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{CSRF_COOKIE_NAME}={nonce}; HttpOnly; SameSite=Lax; Max-Age=600; Path=/oauth/authorize{secure_flag}"
    );
    let cfg_val = config::load_from(&ctx.base_dir, false);
    let rhost = Url::parse(&redirect_uri)
        .ok()
        .and_then(|u| u.host_str().map(|s| s.to_string()))
        .unwrap_or_default();
    let html = render_consent_page(
        &ctx.base_dir,
        &config::get_node_name(&cfg_val),
        &client_name,
        &client_id,
        &rhost,
        DEFAULT_SCOPE,
        &nonce,
        None,
        &params,
    );
    consent_response(StatusCode::OK, html, Some(cookie))
}

async fn oauth_authorize_post(
    State(ctx): State<OAuthCtx>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params: HashMap<String, String> = form_urlencoded::parse(&body)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let (client_id, redirect_uri, client_name) = match validate_authorize_pre(&ctx.base_dir, &params)
    {
        Ok(x) => x,
        Err(resp) => return resp,
    };
    let issuer = resolve_public_base_url(&ctx.base_dir, Some(&headers));
    let state = params.get("state").map(|s| s.as_str()).unwrap_or("");
    let form_csrf = params.get("csrf_token").map(|s| s.as_str()).unwrap_or("");
    let cookie_csrf = extract_cookie(&headers, CSRF_COOKIE_NAME).unwrap_or_default();
    if form_csrf.is_empty() || !security::constant_time_eq(form_csrf, &cookie_csrf) {
        return consent_response(
            StatusCode::FORBIDDEN,
            render_error_page("CSRF Check Failed", "Invalid or missing CSRF token."),
            None,
        );
    }

    let nonce_ok = {
        let mut rt = OAUTH_RT.lock();
        if let Some((exp, _)) = rt.login_nonces.remove(form_csrf) {
            exp > security::now_secs()
        } else {
            false
        }
    };
    if !nonce_ok {
        return consent_response(
            StatusCode::BAD_REQUEST,
            render_error_page("Session Expired", "Authorization form expired. Please retry."),
            None,
        );
    }

    let clear_cookie = format!(
        "{CSRF_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Max-Age=0; Path=/oauth/authorize"
    );
    let decision = params
        .get("decision")
        .map(|s| s.as_str())
        .unwrap_or("approve");
    if decision == "deny" {
        let mut qp = vec![("error", "access_denied"), ("iss", issuer.as_str())];
        if !state.is_empty() {
            qp.push(("state", state));
        }
        let mut resp = Redirect::to(&build_redirect_with_params(&redirect_uri, &qp)).into_response();
        if let Ok(hv) = HeaderValue::from_str(&clear_cookie) {
            resp.headers_mut().append(header::SET_COOKIE, hv);
        }
        return resp;
    }

    let ip = client_ip(&headers);
    let now = security::now_secs();
    {
        let mut rt = OAUTH_RT.lock();
        let dq = rt.login_fails.entry(ip.clone()).or_default();
        while let Some(&t) = dq.front() {
            if now - t > LOGIN_WINDOW_SECONDS {
                dq.pop_front();
            } else {
                break;
            }
        }
        if dq.len() >= LOGIN_MAX_FAILS {
            return consent_response(
                StatusCode::TOO_MANY_REQUESTS,
                render_error_page("Too Many Attempts", "Please wait 5 minutes before retrying."),
                Some(clear_cookie),
            );
        }
    }

    let pw = params.get("password").map(|s| s.as_str()).unwrap_or("");
    let totp = params.get("totp_code").map(|s| s.as_str()).unwrap_or("");
    let pw_ok = verify_login_credential(&ctx.base_dir, pw);
    let totp_ok = if is_totp_required(&ctx.base_dir) {
        let secret = security::load_totp_secret(&ctx.base_dir);
        security::totp_verify(&secret, totp, 1)
    } else {
        true
    };

    if !pw_ok || !totp_ok {
        OAUTH_RT.lock().login_fails.entry(ip).or_default().push_back(now);
        let new_nonce = rand_urlsafe(24);
        OAUTH_RT.lock().login_nonces.insert(
            new_nonce.clone(),
            (now + LOGIN_NONCE_TTL_SECONDS, client_id.clone()),
        );
        let secure_flag = if issuer.starts_with("https://") {
            "; Secure"
        } else {
            ""
        };
        let cookie = format!(
            "{CSRF_COOKIE_NAME}={new_nonce}; HttpOnly; SameSite=Lax; Max-Age=600; Path=/oauth/authorize{secure_flag}"
        );
        let cfg_val = config::load_from(&ctx.base_dir, false);
        let rhost = Url::parse(&redirect_uri)
            .ok()
            .and_then(|u| u.host_str().map(|s| s.to_string()))
            .unwrap_or_default();
        let err_msg = if !pw_ok {
            "Invalid password or admin token."
        } else {
            "Invalid 6-digit TOTP code."
        };
        let html = render_consent_page(
            &ctx.base_dir,
            &config::get_node_name(&cfg_val),
            &client_name,
            &client_id,
            &rhost,
            DEFAULT_SCOPE,
            &new_nonce,
            Some(err_msg),
            &params,
        );
        return consent_response(StatusCode::UNAUTHORIZED, html, Some(cookie));
    }

    OAUTH_RT.lock().login_fails.remove(&ip);
    let code = rand_urlsafe(32);
    let cc = params.get("code_challenge").cloned().unwrap_or_default();
    let resource = params.get("resource").cloned().unwrap_or_else(|| format!("{issuer}/mcp"));
    OAUTH_RT.lock().auth_codes.insert(
        code.clone(),
        json!({
            "client_id": client_id,
            "client_name": client_name,
            "redirect_uri": redirect_uri,
            "code_challenge": cc,
            "scope": DEFAULT_SCOPE,
            "resource": resource,
            "expires_at": now + AUTH_CODE_TTL_SECONDS,
            "used": false,
            "grant_id": Value::Null,
        }),
    );

    let mut qp = vec![("code", code.as_str()), ("iss", issuer.as_str())];
    if !state.is_empty() {
        qp.push(("state", state));
    }
    let mut resp = Redirect::to(&build_redirect_with_params(&redirect_uri, &qp)).into_response();
    if let Ok(hv) = HeaderValue::from_str(&clear_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

fn parse_token_params(headers: &HeaderMap, body: &[u8]) -> HashMap<String, String> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ct.contains("application/json")
        && let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body)
    {
        return map
            .into_iter()
            .filter_map(|(k, v)| match v {
                Value::String(s) => Some((k, s)),
                Value::Number(n) => Some((k, n.to_string())),
                Value::Bool(b) => Some((k, b.to_string())),
                _ => None,
            })
            .collect();
    }
    form_urlencoded::parse(body)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn parse_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let b64 = auth.strip_prefix("Basic ")?;
    let decoded = B64.decode(b64.trim()).ok()?;
    let txt = String::from_utf8(decoded).ok()?;
    let (id, sec) = txt.split_once(':')?;
    let dec_id = form_urlencoded::parse(format!("x={id}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| id.to_string());
    let dec_sec = form_urlencoded::parse(format!("x={sec}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| sec.to_string());
    Some((dec_id, dec_sec))
}

async fn oauth_token(
    State(ctx): State<OAuthCtx>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let params = parse_token_params(&headers, &body);
    let issuer = resolve_public_base_url(&ctx.base_dir, Some(&headers));
    let basic = parse_basic_auth(&headers);
    let client_id = basic
        .as_ref()
        .map(|(id, _)| id.clone())
        .or_else(|| params.get("client_id").cloned())
        .unwrap_or_default();
    let client_secret = basic
        .as_ref()
        .map(|(_, s)| s.clone())
        .or_else(|| params.get("client_secret").cloned())
        .unwrap_or_default();

    let mut store = load_store(&ctx.base_dir);
    let Some(client) = store.pointer(&format!("/clients/{client_id}")).cloned() else {
        return no_store_json(StatusCode::UNAUTHORIZED, json!({"error": "invalid_client"}));
    };
    let auth_method = client
        .get("token_endpoint_auth_method")
        .and_then(|v| v.as_str())
        .unwrap_or("none");
    if auth_method == "client_secret_basic" && basic.is_none() {
        return no_store_json(StatusCode::UNAUTHORIZED, json!({"error": "invalid_client"}));
    }
    if auth_method != "none" {
        let expected_hash = client
            .get("client_secret_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if client_secret.is_empty() || !security::constant_time_eq(&sha256_hex(&client_secret), expected_hash) {
            return no_store_json(StatusCode::UNAUTHORIZED, json!({"error": "invalid_client"}));
        }
    }

    let cfg_val = config::load_from(&ctx.base_dir, false);
    let at_ttl = config::get_i64(&cfg_val, "auth.oauth_access_ttl_seconds", 3600).clamp(300, 86_400) as f64;
    let rt_ttl = config::get_i64(&cfg_val, "auth.oauth_refresh_ttl_seconds", 2_592_000).clamp(3600, 365 * 86_400) as f64;
    let grace_s = config::get_i64(&cfg_val, "auth.oauth_refresh_grace_seconds", 60).clamp(0, 300) as f64;
    let rotate_rt = config::get_bool(&cfg_val, "auth.oauth_rotate_refresh_tokens", true);
    let now = security::now_secs();
    let grant_type = params.get("grant_type").map(|s| s.as_str()).unwrap_or("");

    if grant_type == "authorization_code" {
        let code = params.get("code").map(|s| s.as_str()).unwrap_or("");
        let redirect_uri = params.get("redirect_uri").map(|s| s.as_str()).unwrap_or("");
        let verifier = params.get("code_verifier").map(|s| s.as_str()).unwrap_or("");
        if code.is_empty() || redirect_uri.is_empty() || verifier.is_empty() {
            return no_store_json(StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}));
        }

        let rec = {
            let rt = OAUTH_RT.lock();
            rt.auth_codes.get(code).cloned()
        };
        let Some(rec) = rec else {
            return no_store_json(StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}));
        };
        if rec.get("used").and_then(|v| v.as_bool()).unwrap_or(false) {
            if let Some(gid) = rec.get("grant_id").and_then(|v| v.as_str()) {
                revoke_grant_in_store(&mut store, gid, "auth_code_replay");
                let _ = save_store(&ctx.base_dir, &store);
            }
            security::audit_log(&ctx.base_dir, "oauth_code_replay", &format!("client_id={client_id}"));
            return no_store_json(StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}));
        }
        if rec.get("expires_at").and_then(|v| v.as_f64()).unwrap_or(0.0) <= now
            || rec.get("client_id").and_then(|v| v.as_str()) != Some(&client_id)
            || rec.get("redirect_uri").and_then(|v| v.as_str()) != Some(redirect_uri)
        {
            return no_store_json(StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}));
        }
        let req_res = params.get("resource").map(|s| s.as_str()).unwrap_or("");
        if !resource_matches(req_res, &issuer) {
            return no_store_json(StatusCode::BAD_REQUEST, json!({"error": "invalid_target"}));
        }
        if !CODE_VERIFIER_RE.is_match(verifier) {
            return no_store_json(StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}));
        }
        let mut h = Sha256::new();
        h.update(verifier.as_bytes());
        let computed = B64URL.encode(h.finalize());
        let expected_cc = rec.get("code_challenge").and_then(|v| v.as_str()).unwrap_or("");
        if !security::constant_time_eq(&computed, expected_cc) {
            return no_store_json(StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}));
        }

        let rand_g: [u8; 4] = rand::random();
        let grant_id = format!("grant_{}", hex::encode(rand_g));
        let access_tok = format!("gpa_at_{}", rand_urlsafe(32));
        let refresh_tok = format!("gpa_rt_{}", rand_urlsafe(36));
        let at_hash = sha256_hex(&access_tok);
        let rt_hash = sha256_hex(&refresh_tok);
        let resource = rec
            .get("resource")
            .and_then(|v| v.as_str())
            .unwrap_or(&format!("{issuer}/mcp"))
            .to_string();

        {
            let mut rt = OAUTH_RT.lock();
            if let Some(entry) = rt.auth_codes.get_mut(code) {
                entry["used"] = json!(true);
                entry["grant_id"] = json!(grant_id);
            }
        }

        store["grants"][&grant_id] = json!({
            "grant_id": grant_id,
            "client_id": client_id,
            "client_name": client.get("client_name").cloned().unwrap_or(json!("MCP Client")),
            "scope": DEFAULT_SCOPE,
            "resource": resource,
            "created_at": security::iso_now(),
            "last_used_at": security::iso_now(),
            "active_refresh_hash": rt_hash,
            "revoked": false,
        });
        store["access_tokens"][&at_hash] = json!({
            "grant_id": grant_id,
            "client_id": client_id,
            "scope": DEFAULT_SCOPE,
            "resource": resource,
            "issued_at": now,
            "expires_at": now + at_ttl,
            "revoked": false,
        });
        store["refresh_tokens"][&rt_hash] = json!({
            "grant_id": grant_id,
            "client_id": client_id,
            "scope": DEFAULT_SCOPE,
            "resource": resource,
            "issued_at": now,
            "expires_at": now + rt_ttl,
            "used": false,
            "revoked": false,
        });
        let _ = save_store(&ctx.base_dir, &store);

        return no_store_json(
            StatusCode::OK,
            json!({
                "access_token": access_tok,
                "token_type": "Bearer",
                "expires_in": at_ttl as i64,
                "refresh_token": refresh_tok,
                "scope": DEFAULT_SCOPE,
            }),
        );
    }

    if grant_type == "refresh_token" {
        let rt_raw = params.get("refresh_token").map(|s| s.as_str()).unwrap_or("");
        if rt_raw.is_empty() {
            return no_store_json(StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}));
        }
        let rt_hash = sha256_hex(rt_raw);
        let Some(rt_rec) = store.pointer(&format!("/refresh_tokens/{rt_hash}")).cloned() else {
            return no_store_json(StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}));
        };
        let grant_id = rt_rec
            .get("grant_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let used = rt_rec.get("used").and_then(|v| v.as_bool()).unwrap_or(false);
        let revoked = rt_rec.get("revoked").and_then(|v| v.as_bool()).unwrap_or(false);
        let rt_cid = rt_rec.get("client_id").and_then(|v| v.as_str()).unwrap_or("");

        if rt_cid != client_id {
            if used {
                revoke_grant_in_store(&mut store, &grant_id, "refresh_token_replay");
                let _ = save_store(&ctx.base_dir, &store);
            }
            return no_store_json(StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}));
        }
        let grant = store.pointer(&format!("/grants/{grant_id}")).cloned();
        let grant_revoked = grant
            .as_ref()
            .and_then(|g| g.get("revoked").and_then(|v| v.as_bool()))
            .unwrap_or(true);
        if revoked || grant.is_none() || grant_revoked {
            if !grant_revoked {
                revoke_grant_in_store(&mut store, &grant_id, "refresh_token_replay");
                let _ = save_store(&ctx.base_dir, &store);
            }
            return no_store_json(StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}));
        }
        if rt_rec.get("expires_at").and_then(|v| v.as_f64()).unwrap_or(0.0) <= now {
            store["refresh_tokens"][&rt_hash]["revoked"] = json!(true);
            let _ = save_store(&ctx.base_dir, &store);
            return no_store_json(StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}));
        }

        if used {
            let active_rt_hash = grant
                .as_ref()
                .and_then(|g| g.get("active_refresh_hash").and_then(|v| v.as_str()))
                .unwrap_or("");
            let grace_hit = {
                let rt = OAUTH_RT.lock();
                rt.refresh_grace_cache.get(&rt_hash).and_then(
                    |(g_exp, cid, gid, next_hash, at_exp, payload)| {
                        if *g_exp > now
                            && cid == &client_id
                            && gid == &grant_id
                            && next_hash == active_rt_hash
                        {
                            let mut p = payload.clone();
                            p["expires_in"] = json!((*at_exp - now).max(1.0) as i64);
                            Some(p)
                        } else {
                            None
                        }
                    },
                )
            };
            if let Some(cached) = grace_hit {
                security::audit_log(
                    &ctx.base_dir,
                    "oauth_refresh_grace_hit",
                    &format!("grant_id={grant_id}"),
                );
                return no_store_json(StatusCode::OK, cached);
            }
            revoke_grant_in_store(&mut store, &grant_id, "refresh_token_replay");
            let _ = save_store(&ctx.base_dir, &store);
            security::audit_log(
                &ctx.base_dir,
                "oauth_refresh_replay",
                &format!("grant_id={grant_id} client_id={client_id}"),
            );
            return no_store_json(StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}));
        }

        let resource = rt_rec
            .get("resource")
            .and_then(|v| v.as_str())
            .unwrap_or(&format!("{issuer}/mcp"))
            .to_string();
        let new_at = format!("gpa_at_{}", rand_urlsafe(32));
        let new_at_hash = sha256_hex(&new_at);
        let at_exp = now + at_ttl;
        store["access_tokens"][&new_at_hash] = json!({
            "grant_id": grant_id,
            "client_id": client_id,
            "scope": DEFAULT_SCOPE,
            "resource": resource,
            "issued_at": now,
            "expires_at": at_exp,
            "revoked": false,
        });
        store["grants"][&grant_id]["last_used_at"] = json!(security::iso_now());

        let returned_rt = if rotate_rt {
            let new_rt = format!("gpa_rt_{}", rand_urlsafe(36));
            let new_rt_hash = sha256_hex(&new_rt);
            store["refresh_tokens"][&rt_hash]["used"] = json!(true);
            store["refresh_tokens"][&rt_hash]["used_at"] = json!(now);
            store["refresh_tokens"][&new_rt_hash] = json!({
                "grant_id": grant_id,
                "client_id": client_id,
                "scope": DEFAULT_SCOPE,
                "resource": resource,
                "issued_at": now,
                "expires_at": now + rt_ttl,
                "used": false,
                "revoked": false,
            });
            store["grants"][&grant_id]["active_refresh_hash"] = json!(new_rt_hash);
            let payload = json!({
                "access_token": new_at,
                "token_type": "Bearer",
                "expires_in": at_ttl as i64,
                "refresh_token": new_rt,
                "scope": DEFAULT_SCOPE,
            });
            if grace_s > 0.0 {
                OAUTH_RT.lock().refresh_grace_cache.insert(
                    rt_hash,
                    (now + grace_s, client_id.clone(), grant_id.clone(), new_rt_hash, at_exp, payload.clone()),
                );
            }
            let _ = save_store(&ctx.base_dir, &store);
            return no_store_json(StatusCode::OK, payload);
        } else {
            rt_raw.to_string()
        };

        let _ = save_store(&ctx.base_dir, &store);
        return no_store_json(
            StatusCode::OK,
            json!({
                "access_token": new_at,
                "token_type": "Bearer",
                "expires_in": at_ttl as i64,
                "refresh_token": returned_rt,
                "scope": DEFAULT_SCOPE,
            }),
        );
    }

    no_store_json(
        StatusCode::BAD_REQUEST,
        json!({"error": "unsupported_grant_type"}),
    )
}

async fn oauth_revoke(State(ctx): State<OAuthCtx>, headers: HeaderMap, body: Bytes) -> Response {
    let params = parse_token_params(&headers, &body);
    let token = params.get("token").map(|s| s.as_str()).unwrap_or("");
    if token.is_empty() {
        return no_store_json(StatusCode::OK, json!({"ok": true}));
    }
    let caller_cid = parse_basic_auth(&headers)
        .map(|(id, _)| id)
        .or_else(|| params.get("client_id").cloned())
        .unwrap_or_default();
    let h = sha256_hex(token);
    let mut store = load_store(&ctx.base_dir);
    let rec = store
        .pointer(&format!("/access_tokens/{h}"))
        .or_else(|| store.pointer(&format!("/refresh_tokens/{h}")))
        .cloned();
    if let Some(r) = rec {
        let rec_cid = r.get("client_id").and_then(|v| v.as_str()).unwrap_or("");
        if (caller_cid.is_empty() || rec_cid == caller_cid)
            && let Some(gid) = r.get("grant_id").and_then(|v| v.as_str())
        {
            revoke_grant_in_store(&mut store, gid, "client_revoked");
            let _ = save_store(&ctx.base_dir, &store);
        }
    }
    no_store_json(StatusCode::OK, json!({"ok": true}))
}

pub fn oauth_router(base_dir: Arc<PathBuf>) -> Router {
    let ctx = OAuthCtx { base_dir };
    Router::new()
        .route("/.well-known/oauth-protected-resource", get(protected_resource_meta))
        .route("/.well-known/oauth-protected-resource/mcp", get(protected_resource_meta))
        .route("/.well-known/oauth-authorization-server", get(auth_server_meta))
        .route("/.well-known/oauth-authorization-server/mcp", get(auth_server_meta))
        .route("/.well-known/openid-configuration", get(auth_server_meta))
        .route("/oauth/register", post(oauth_register))
        .route("/oauth/authorize", get(oauth_authorize_get).post(oauth_authorize_post))
        .route("/oauth/token", post(oauth_token))
        .route("/oauth/revoke", post(oauth_revoke))
        .with_state(ctx)
}

pub fn run_oauth_cli(base_dir: &Path, args: &[String]) -> Result<()> {
    if args.iter().any(|a| a == "--status") {
        let s = list_grants_summary(base_dir);
        println!("{}", serde_json::to_string_pretty(&s)?);
        return Ok(());
    }
    if args.iter().any(|a| a == "--clear-password") {
        let cleared = clear_password(base_dir);
        println!("custom_password_cleared={cleared}");
        return Ok(());
    }
    if args.iter().any(|a| a == "--set-password") {
        eprint!("Enter new OAuth password (min 8 chars): ");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        set_password(base_dir, line.trim_end_matches(['\r', '\n']))?;
        println!("OAuth custom password saved (PBKDF2-HMAC-SHA256).");
        return Ok(());
    }
    println!("Usage: gemini-pc-agent oauth [--set-password | --clear-password | --status]");
    Ok(())
}

// Keep unused imports clean for cross-platform builds
#[allow(dead_code)]
fn _unused_types(_: Option<SocketAddr>, _: Map<String, Value>) {}

use crate::agent_brain;
use crate::capabilities;
use crate::config;
use crate::oauth;
use crate::security;
use crate::supervisor;
use crate::tool_registry::ToolRegistry;
use crate::tools;
use anyhow::Result;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures::stream::{self, Stream};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

#[derive(Clone)]
pub struct McpServerState {
    pub base_dir: Arc<PathBuf>,
    pub mcp_token: String,
    pub auth_mode: String,
    pub stateless_http: bool,
    pub keep_alive_timeout: u64,
    pub sse_tx: broadcast::Sender<String>,
}

fn check_resource_access(base: &Path, uri: &str, cfg_val: &Value) -> bool {
    let active_prof = config::get_str(cfg_val, "security.active_profile", "");
    if active_prof == "read_only"
        && matches!(uri, "pc://memory" | "pc://logs/recent" | "pc://agent/rules")
    {
        return false;
    }
    let mode = config::get_str(cfg_val, "security.access_scope.mode", "project");
    if mode != "full" {
        let mut dummy = serde_json::Map::new();
        dummy.insert("path".to_string(), json!("."));
        let (ok, _) = security::check_access_scope("read_file", &mut dummy, cfg_val);
        if !ok {
            return false;
        }
    }
    let _ = base;
    true
}

fn read_resource(base: &Path, uri: &str, cfg_val: &Value) -> Result<String, String> {
    if !check_resource_access(base, uri, cfg_val) {
        return Err(format!("Access to resource '{uri}' denied by current profile or access scope."));
    }
    let raw = match uri {
        "pc://system/summary" => tools::core_tools::get_system_info(base),
        "pc://memory" => {
            let mem_name = config::get_str(cfg_val, "features.memory_file", "memory.md");
            let fname = Path::new(&mem_name)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "memory.md".to_string());
            let p = base.join(fname);
            fs::read_to_string(p)
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "(memory.md is empty)".to_string())
        }
        "pc://logs/recent" => {
            let txt = supervisor::tail_log_file(&security::action_log_path(base), 40, 65_536);
            if txt.trim().is_empty() {
                "(no audit log entries yet)".to_string()
            } else {
                txt
            }
        }
        "pc://agent/rules" => {
            let rd = agent_brain::load_rules(base);
            let persona = rd.get("persona").and_then(|v| v.as_str()).unwrap_or("coding");
            let content = rd.get("content").and_then(|v| v.as_str()).unwrap_or("");
            format!("# Active Persona: {persona}\n\n{content}")
        }
        other => return Err(format!("Unknown resource: {other}")),
    };
    Ok(security::sanitize_output(base, &raw))
}

fn list_resources(base: &Path, cfg_val: &Value) -> Vec<Value> {
    let defs = [
        ("pc://system/summary", "System Summary", "Live OS, CPU, RAM, disk & process summary"),
        ("pc://memory", "Persistent Memory", "Contents of memory.md"),
        ("pc://logs/recent", "Recent Audit Logs", "Last 40 entries of logs/actions.log"),
        ("pc://agent/rules", "Agent Rules", "Active persona & AGENT_RULES.md"),
    ];
    defs.iter()
        .filter(|(uri, _, _)| check_resource_access(base, uri, cfg_val))
        .map(|(uri, name, desc)| {
            json!({
                "uri": uri,
                "name": name,
                "description": desc,
                "mimeType": "text/plain",
            })
        })
        .collect()
}

fn list_prompts() -> Vec<Value> {
    vec![
        json!({
            "name": "agent_bootstrap",
            "description": "Load AGENT_RULES.md, persistent memory, and optional current task.",
            "arguments": [{"name": "task", "description": "Optional current task", "required": false}]
        }),
        json!({
            "name": "daily_health_check",
            "description": "Inspect system metrics, battery, and recent audit logs.",
            "arguments": []
        }),
        json!({
            "name": "safe_workspace_cleanup",
            "description": "Safely review a folder and propose cleanup before deleting/moving files.",
            "arguments": [{"name": "folder", "description": "Folder to inspect (defaults to Downloads)", "required": false}]
        }),
    ]
}

fn get_prompt(base: &Path, name: &str, args: &Value, cfg_val: &Value) -> Result<Value, String> {
    let raw = match name {
        "agent_bootstrap" => {
            let task = args.get("task").and_then(|v| v.as_str()).unwrap_or("").trim();
            let rules = agent_brain::load_rules(base);
            let rules_txt = rules.get("content").and_then(|v| v.as_str()).unwrap_or("");
            let mem = read_resource(base, "pc://memory", cfg_val).unwrap_or_default();
            if task.is_empty() {
                format!("{rules_txt}\n\n---\n{mem}")
            } else {
                format!("{rules_txt}\n\n---\n{mem}\n\n---\nCurrent Task: {task}")
            }
        }
        "daily_health_check" => {
            "Run get_system_info, get_battery_info, and read pc://logs/recent. Summarize anomalies, disk space, and recent agent actions.".to_string()
        }
        "safe_workspace_cleanup" => {
            let default_dl = dirs::download_dir()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "Downloads".to_string());
            let folder = args
                .get("folder")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&default_dl);
            format!(
                "Call list_directory on '{folder}', identify temporary/duplicate/large files, and propose a cleanup plan BEFORE calling move_path or delete_path."
            )
        }
        other => return Err(format!("Unknown prompt: {other}")),
    };
    Ok(json!({
        "messages": [{
            "role": "user",
            "content": { "type": "text", "text": security::sanitize_output(base, &raw) }
        }]
    }))
}

pub async fn handle_jsonrpc(base: &Path, req: &Value) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(json!({}));
    let cfg_val = config::load_from(base, false);

    // Notifications (no id) require no response
    if id.is_none() && method.starts_with("notifications/") {
        return None;
    }
    let resp_id = id.unwrap_or(Value::Null);

    let result = match method {
        "initialize" => {
            let proto = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2024-11-05");
            let instr = agent_brain::build_mcp_instructions(base, 6000);
            Ok(json!({
                "protocolVersion": proto,
                "capabilities": {
                    "tools": { "listChanged": true },
                    "resources": { "subscribe": false, "listChanged": false },
                    "prompts": { "listChanged": false },
                },
                "serverInfo": {
                    "name": config::get_node_name(&cfg_val),
                    "version": config::get_app_version(base),
                },
                "instructions": instr,
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => {
            let list = tools::list_visible_mcp_tools(base).await;
            Ok(json!({ "tools": list }))
        }
        "tools/call" => {
            let tname = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            Ok(tools::call_tool_enforced(base, tname, args).await)
        }
        "resources/list" => Ok(json!({ "resources": list_resources(base, &cfg_val) })),
        "resources/read" => {
            let uri = params.get("uri").and_then(|v| v.as_str()).unwrap_or("");
            match read_resource(base, uri, &cfg_val) {
                Ok(text) => Ok(json!({
                    "contents": [{ "uri": uri, "mimeType": "text/plain", "text": text }]
                })),
                Err(e) => Err((-32002, e)),
            }
        }
        "prompts/list" => Ok(json!({ "prompts": list_prompts() })),
        "prompts/get" => {
            let pname = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let pargs = params.get("arguments").cloned().unwrap_or(json!({}));
            match get_prompt(base, pname, &pargs, &cfg_val) {
                Ok(res) => Ok(res),
                Err(e) => Err((-32602, e)),
            }
        }
        other => Err((-32601, format!("Method not found: {other}"))),
    };

    Some(match result {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": resp_id, "result": res }),
        Err((code, msg)) => json!({
            "jsonrpc": "2.0",
            "id": resp_id,
            "error": { "code": code, "message": msg }
        }),
    })
}

async fn health_handler(State(st): State<McpServerState>) -> impl IntoResponse {
    let cfg_val = config::load_from(&st.base_dir, false);
    let caps = capabilities::get_platform_capabilities();
    let builtins = ToolRegistry::list_by_source("builtin");
    let avail = builtins
        .iter()
        .filter(|s| capabilities::is_tool_available(&s.name, &caps).0)
        .count();
    let visible = builtins
        .iter()
        .filter(|s| {
            capabilities::is_tool_available(&s.name, &caps).0
                && security::effective_policy(&s.name, &cfg_val) != "deny"
        })
        .count();
    let active_jobs = supervisor::get_supervisor(&st.base_dir).active_count();
    let node = capabilities::build_node_summary(&st.base_dir, &cfg_val, active_jobs, Some(&caps));
    let auth_label = if st.auth_mode == "oauth" {
        "oauth2.1"
    } else if !st.mcp_token.is_empty() {
        "bearer-token"
    } else {
        "none"
    };
    axum::Json(json!({
        "status": "ok",
        "server": node["name"],
        "version": node["version"],
        "platform": node["platform"],
        "display_server": node["display_server"],
        "node": node,
        "transports": ["/mcp (streamable http)", "/sse (sse)"],
        "auth": auth_label,
        "tools": builtins.len(),
        "tools_available": avail,
        "tools_visible": visible,
        "active_jobs": active_jobs,
        "mcp_version": "rust-2024-11-05",
        "runtime": format!("gemini-pc-agent-rust/{}", env!("CARGO_PKG_VERSION")),
        "stateless_http": st.stateless_http,
        "keep_alive_timeout": st.keep_alive_timeout,
    }))
}

async fn mcp_post_handler(State(st): State<McpServerState>, body: Bytes) -> Response {
    let Ok(parsed) = serde_json::from_slice::<Value>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "Parse error" }
            })),
        )
            .into_response();
    };
    if let Some(arr) = parsed.as_array() {
        let mut responses = Vec::new();
        for item in arr {
            if let Some(r) = handle_jsonrpc(&st.base_dir, item).await {
                responses.push(r);
            }
        }
        if responses.is_empty() {
            return StatusCode::ACCEPTED.into_response();
        }
        return (StatusCode::OK, axum::Json(Value::Array(responses))).into_response();
    }
    match handle_jsonrpc(&st.base_dir, &parsed).await {
        Some(resp) => (StatusCode::OK, axum::Json(resp)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn mcp_get_handler(State(st): State<McpServerState>) -> Response {
    if st.stateless_http {
        let mut resp = (
            StatusCode::METHOD_NOT_ALLOWED,
            axum::Json(json!({
                "jsonrpc": "2.0",
                "id": "server-error",
                "error": {
                    "code": -32600,
                    "message": "Method Not Allowed: Standalone GET SSE stream is disabled in stateless_http mode."
                }
            })),
        )
            .into_response();
        resp.headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        return resp;
    }
    sse_endpoint_inner(st.sse_tx.subscribe()).into_response()
}

async fn mcp_delete_handler() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn sse_handler(State(st): State<McpServerState>) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    sse_endpoint_inner(st.sse_tx.subscribe())
}

fn sse_endpoint_inner(rx: broadcast::Receiver<String>) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let init = stream::once(async {
        Ok::<Event, Infallible>(Event::default().event("endpoint").data("/messages/"))
    });
    let events = stream::unfold(rx, |mut r| async move {
        match r.recv().await {
            Ok(msg) => Some((Ok(Event::default().event("message").data(msg)), r)),
            Err(_) => None,
        }
    });
    let combined = futures::StreamExt::chain(init, events);
    Sse::new(combined).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping"))
}

async fn messages_post_handler(State(st): State<McpServerState>, body: Bytes) -> Response {
    let Ok(parsed) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if let Some(resp) = handle_jsonrpc(&st.base_dir, &parsed).await {
        let _ = st.sse_tx.send(resp.to_string());
        return (StatusCode::ACCEPTED, axum::Json(resp)).into_response();
    }
    StatusCode::ACCEPTED.into_response()
}

fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let rest = raw.strip_prefix("Bearer ").or_else(|| raw.strip_prefix("bearer "))?;
    let tok = rest.trim();
    if tok.is_empty() { None } else { Some(tok.to_string()) }
}

async fn auth_and_observability_mw(
    State(st): State<McpServerState>,
    mut req: Request,
    next: Next,
) -> Response {
    let t0 = Instant::now();
    let method = req.method().clone();
    let orig_path = req.uri().path().to_string();
    let trimmed_path = orig_path.trim_end_matches('/');
    let trimmed_path = if trimmed_path.is_empty() { "/" } else { trimmed_path };

    let mut path_for_log = orig_path.clone();

    let authorized = if st.auth_mode == "oauth" {
        if oauth::OAUTH_PUBLIC_PATHS.contains(&trimmed_path) {
            true
        } else {
            let base_url = oauth::resolve_public_base_url(&st.base_dir, Some(req.headers()));
            match extract_bearer(req.headers()) {
                Some(tok) => oauth::verify_access_token(&st.base_dir, &tok, &base_url).is_some(),
                None => false,
            }
        }
    } else if trimmed_path == "/" || trimmed_path == "/health" || st.mcp_token.is_empty() {
        true
    } else {
        let mut candidate = extract_bearer(req.headers())
            .or_else(|| {
                req.headers()
                    .get("x-api-key")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.trim().to_string())
            })
            .or_else(|| {
                req.uri().query().and_then(|q| {
                    form_urlencoded::parse(q.as_bytes()).find_map(|(k, v)| {
                        if k == "token" || k == "access_token" {
                            Some(v.into_owned())
                        } else {
                            None
                        }
                    })
                })
            });

        // Support /<TOKEN>/mcp prefix stripping
        if candidate.is_none()
            && let Some(stripped) = orig_path.strip_prefix('/')
            && let Some((seg, rest)) = stripped.split_once('/')
            && security::constant_time_eq(seg, &st.mcp_token)
        {
            candidate = Some(seg.to_string());
            let new_path = format!("/{rest}");
            path_for_log = format!("/<redacted>/{rest}");
            let new_pq = match req.uri().query() {
                Some(q) => format!("{new_path}?{q}"),
                None => new_path,
            };
            if let Ok(new_uri) = new_pq.parse() {
                *req.uri_mut() = new_uri;
            }
        }

        candidate
            .as_deref()
            .map(|c| security::constant_time_eq(c, &st.mcp_token))
            .unwrap_or(false)
    };

    if !authorized {
        let status = StatusCode::UNAUTHORIZED;
        let resp = if st.auth_mode == "oauth" {
            let base_url = oauth::resolve_public_base_url(&st.base_dir, Some(req.headers()));
            let meta_url = format!("{base_url}/.well-known/oauth-protected-resource/mcp");
            let has_bearer = extract_bearer(req.headers()).is_some();
            let www = if has_bearer {
                format!("Bearer realm=\"GeminiPCAgent\", resource_metadata=\"{meta_url}\", scope=\"mcp:tools\", error=\"invalid_token\"")
            } else {
                format!("Bearer realm=\"GeminiPCAgent\", resource_metadata=\"{meta_url}\", scope=\"mcp:tools\"")
            };
            let mut r = (
                status,
                axum::Json(json!({
                    "error": "unauthorized",
                    "error_description": "OAuth 2.1 Bearer access token required.",
                    "resource_metadata": meta_url,
                })),
            )
                .into_response();
            r.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            if let Ok(hv) = HeaderValue::from_str(&www) {
                r.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
            }
            r
        } else {
            (
                status,
                axum::Json(json!({
                    "error": "unauthorized",
                    "hint": "Provide Authorization: Bearer <token>, X-API-Key, ?token=<token>, or /<token>/mcp",
                })),
            )
                .into_response()
        };
        log_http(&st.base_dir, &method, &path_for_log, status, t0, req.headers());
        return resp;
    }

    let resp = next.run(req).await;
    let status = resp.status();
    if !(method == Method::GET && trimmed_path == "/health" && status.as_u16() < 400) {
        log_http(&st.base_dir, &method, &path_for_log, status, t0, &HeaderMap::new());
    }
    resp
}

fn log_http(
    base: &Path,
    method: &Method,
    path: &str,
    status: StatusCode,
    t0: Instant,
    headers: &HeaderMap,
) {
    let sid = if headers.contains_key("mcp-session-id") {
        "present"
    } else {
        "none"
    };
    let proto = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-");
    let line = format!(
        "[{}] [http] {method} {path} -> {} ({}ms, sid={sid}, proto={proto})",
        security::iso_now(),
        status.as_u16(),
        t0.elapsed().as_millis()
    );
    eprintln!("{}", security::sanitize_output(base, &line));
}

pub fn build_mcp_router(base_dir: Arc<PathBuf>, auth_mode_override: Option<&str>) -> Router {
    let cfg_val = config::load_from(&base_dir, false);
    let auth_mode = auth_mode_override
        .map(|s| s.to_string())
        .unwrap_or_else(|| config::get_str(&cfg_val, "auth.mode", "oauth"));
    let mcp_token = std::env::var("GEMINI_AGENT_TOKEN")
        .unwrap_or_default()
        .trim()
        .to_string();
    let stateless_http = config::get_bool(&cfg_val, "server.stateless_http", true);
    let keep_alive_timeout =
        config::get_i64(&cfg_val, "server.keep_alive_timeout", 120).max(15) as u64;
    let (sse_tx, _) = broadcast::channel(64);

    let st = McpServerState {
        base_dir: base_dir.clone(),
        mcp_token,
        auth_mode: auth_mode.clone(),
        stateless_http,
        keep_alive_timeout,
        sse_tx,
    };

    let mut router = Router::new()
        .route("/health", get(health_handler))
        .route(
            "/mcp",
            post(mcp_post_handler)
                .get(mcp_get_handler)
                .delete(mcp_delete_handler),
        )
        .route("/sse", get(sse_handler))
        .route("/messages/", post(messages_post_handler))
        .route("/messages", post(messages_post_handler))
        .with_state(st.clone());

    if auth_mode == "oauth" {
        router = router.merge(oauth::oauth_router(base_dir));
    } else {
        router = router
            .route(
                "/{token}/mcp",
                post(mcp_post_handler)
                    .get(mcp_get_handler)
                    .delete(mcp_delete_handler)
                    .with_state(st.clone()),
            )
            .route("/{token}/sse", get(sse_handler).with_state(st.clone()))
            .route(
                "/{token}/messages/",
                post(messages_post_handler).with_state(st.clone()),
            )
            .route(
                "/{token}/messages",
                post(messages_post_handler).with_state(st.clone()),
            );
    }

    router.layer(middleware::from_fn_with_state(
        st,
        auth_and_observability_mw,
    ))
}

pub async fn run_mcp_server(base_dir: PathBuf, port: Option<u16>, host: Option<String>) -> Result<()> {
    let cfg_val = config::load_from(&base_dir, true);
    let eff_host = host
        .or_else(|| std::env::var("GEMINI_AGENT_HOST").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| config::get_str(&cfg_val, "server.host", "127.0.0.1"));
    let eff_port = port
        .or_else(|| {
            std::env::var("GEMINI_AGENT_PORT")
                .ok()
                .and_then(|s| s.parse().ok())
        })
        .unwrap_or_else(|| config::get_i64(&cfg_val, "server.port", 8767) as u16);

    let logs = security::logs_dir(&base_dir);
    let _ = fs::create_dir_all(&logs);
    let pid = std::process::id();
    let pid_file = logs.join("server.pid");
    let sentinel = logs.join(format!(".graceful-stop-{pid}"));
    let _ = fs::write(&pid_file, pid.to_string());

    let app = build_mcp_router(Arc::new(base_dir.clone()), None);
    let addr: SocketAddr = format!("{eff_host}:{eff_port}").parse()?;
    let listener = TcpListener::bind(addr).await?;
    eprintln!(
        "[{}] MCP server listening on http://{addr} (auth={})",
        security::iso_now(),
        config::get_str(&cfg_val, "auth.mode", "oauth")
    );

    let sentinel_c = sentinel.clone();
    let shutdown = async move {
        loop {
            if sentinel_c.exists() {
                break;
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                _ = tokio::signal::ctrl_c() => break,
            }
        }
    };

    let res = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await;
    let _ = fs::remove_file(&sentinel);
    let _ = fs::remove_file(&pid_file);
    res?;
    Ok(())
}

#[allow(dead_code)]
fn _unused(_: Query<HashMap<String, String>>) {}

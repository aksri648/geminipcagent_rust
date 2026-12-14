use crate::config;
use crate::platform;
use crate::security;
use crate::tool_registry::ToolRegistry;
use anyhow::{Result, bail};
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

const CACHE_TTL_SEC: f64 = 45.0;

static SERVER_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9_]{2,32}$").unwrap());

#[derive(Default)]
struct BridgeCache {
    mtime: Option<SystemTime>,
    ts: Option<Instant>,
    tools: Vec<Value>,
}

static CACHE: LazyLock<Mutex<BridgeCache>> = LazyLock::new(|| Mutex::new(BridgeCache::default()));

pub fn mcp_servers_file(base_dir: &Path) -> PathBuf {
    base_dir.join("mcp_servers.json")
}

pub fn sanitize_server_id(raw: &str) -> String {
    let low = raw.trim().to_ascii_lowercase();
    let mut out = String::new();
    let mut last_under = false;
    for ch in low.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
            last_under = false;
        } else if !last_under {
            out.push('_');
            last_under = true;
        }
    }
    out.trim_matches('_').chars().take(32).collect()
}

pub fn validate_server_entry(raw: &Value) -> Result<Value> {
    let obj = raw
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("server entry must be an object"))?;
    let id_raw = obj.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let id = sanitize_server_id(id_raw);
    if !SERVER_ID_RE.is_match(&id) {
        bail!("invalid server id {id_raw:?}: must match ^[a-z0-9_]{{2,32}}$");
    }
    let name = obj
        .get("name")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(&id)
        .to_string();
    let transport = obj
        .get("transport")
        .and_then(|v| v.as_str())
        .unwrap_or("stdio")
        .trim()
        .to_ascii_lowercase();
    if !matches!(transport.as_str(), "stdio" | "http" | "sse") {
        bail!("invalid transport {transport:?}: expected stdio, http, or sse");
    }
    let command = obj
        .get("command")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let args: Vec<Value> = match obj.get("args") {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(|s| Value::String(s.to_string())))
            .collect(),
        Some(Value::String(s)) => s
            .split_whitespace()
            .map(|p| Value::String(p.to_string()))
            .collect(),
        _ => Vec::new(),
    };
    let url = obj
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if transport == "stdio" && command.is_empty() {
        bail!("command is required for stdio transport");
    }
    if matches!(transport.as_str(), "http" | "sse")
        && !(url.starts_with("http://") || url.starts_with("https://"))
    {
        bail!("url starting with http:// or https:// is required for {transport} transport");
    }
    let headers = obj
        .get("headers")
        .and_then(|v| v.as_object())
        .map(|m| {
            let mut out = Map::new();
            for (k, v) in m {
                if let Some(s) = v.as_str() {
                    out.insert(k.clone(), json!(s));
                }
            }
            Value::Object(out)
        })
        .unwrap_or_else(|| json!({}));
    let env = obj
        .get("env")
        .and_then(|v| v.as_object())
        .map(|m| {
            let mut out = Map::new();
            for (k, v) in m {
                if let Some(s) = v.as_str() {
                    out.insert(k.clone(), json!(s));
                }
            }
            Value::Object(out)
        })
        .unwrap_or_else(|| json!({}));
    let enabled = obj
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    Ok(json!({
        "id": id,
        "name": name,
        "transport": transport,
        "command": command,
        "args": args,
        "url": url,
        "headers": headers,
        "env": env,
        "enabled": enabled,
    }))
}

pub fn load_servers(base_dir: &Path) -> Vec<Value> {
    let raw = security::read_json_retry(&mcp_servers_file(base_dir), json!({ "servers": [] }));
    raw.get("servers")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
}

pub fn save_servers(base_dir: &Path, servers: &[Value]) -> Result<()> {
    security::write_json_atomic(
        &mcp_servers_file(base_dir),
        &json!({ "servers": servers }),
    )?;
    let mut c = CACHE.lock();
    c.mtime = None;
    c.ts = None;
    c.tools.clear();
    Ok(())
}

pub fn parse_external_tool_name(base_dir: &Path, name: &str) -> Option<(String, String)> {
    let (sid, tname) = name.split_once("__")?;
    let servers = load_servers(base_dir);
    let enabled = servers.iter().any(|s| {
        s.get("id").and_then(|v| v.as_str()) == Some(sid)
            && s.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false)
    });
    if enabled && !tname.is_empty() {
        Some((sid.to_string(), tname.to_string()))
    } else {
        None
    }
}

async fn stdio_rpc_session(
    server_cfg: &Value,
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value> {
    let command = server_cfg
        .get("command")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let args: Vec<String> = server_cfg
        .get("args")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let extra_env: HashMap<String, String> = server_cfg
        .get("env")
        .and_then(|v| v.as_object())
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();

    let mut cmd = Command::new(command);
    cmd.args(&args)
        .env_clear()
        .envs(platform::filter_subprocess_env(Some(&extra_env)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd.spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("missing child stdin"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("missing child stdout"))?;
    let mut reader = BufReader::new(stdout).lines();

    let run = async {
        let init = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "gemini-pc-agent", "version": env!("CARGO_PKG_VERSION") }
            }
        });
        stdin.write_all(format!("{init}\n").as_bytes()).await?;
        stdin.flush().await?;
        while let Some(line) = reader.next_line().await? {
            if let Ok(v) = serde_json::from_str::<Value>(&line)
                && v.get("id") == Some(&json!(1))
            {
                break;
            }
        }
        let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        stdin.write_all(format!("{notif}\n").as_bytes()).await?;
        let req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": method,
            "params": params,
        });
        stdin.write_all(format!("{req}\n").as_bytes()).await?;
        stdin.flush().await?;
        while let Some(line) = reader.next_line().await? {
            if let Ok(v) = serde_json::from_str::<Value>(&line)
                && v.get("id") == Some(&json!(2))
            {
                if let Some(err) = v.get("error") {
                    bail!("external MCP error: {err}");
                }
                return Ok(v.get("result").cloned().unwrap_or(Value::Null));
            }
        }
        bail!("external MCP server closed stdout before responding")
    };

    let res = tokio::time::timeout(timeout, run).await;
    let _ = child.kill().await;
    res.map_err(|_| anyhow::anyhow!("external MCP stdio timeout after {:?}", timeout))?
}

async fn http_rpc_session(
    server_cfg: &Value,
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value> {
    let url = server_cfg
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let client = reqwest::Client::builder().timeout(timeout).build()?;
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::ACCEPT,
        "application/json, text/event-stream".parse().unwrap(),
    );
    if let Some(hmap) = server_cfg.get("headers").and_then(|v| v.as_object()) {
        for (k, v) in hmap {
            if let (Ok(hn), Some(vs)) = (
                reqwest::header::HeaderName::from_bytes(k.as_bytes()),
                v.as_str(),
            ) && let Ok(hv) = reqwest::header::HeaderValue::from_str(vs)
            {
                headers.insert(hn, hv);
            }
        }
    }

    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "gemini-pc-agent", "version": env!("CARGO_PKG_VERSION") }
        }
    });
    let init_resp = client
        .post(url)
        .headers(headers.clone())
        .json(&init)
        .send()
        .await?;
    let sid = init_resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let _ = init_resp.text().await;

    if let Some(s) = sid
        && let Ok(hv) = reqwest::header::HeaderValue::from_str(&s)
    {
        headers.insert("mcp-session-id", hv);
    }

    let req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": method,
        "params": params,
    });
    let resp = client.post(url).headers(headers).json(&req).send().await?;
    let body = resp.text().await?;
    let parsed = parse_json_or_sse_data(&body)?;
    if let Some(err) = parsed.get("error") {
        bail!("external MCP HTTP error: {err}");
    }
    Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
}

fn parse_json_or_sse_data(body: &str) -> Result<Value> {
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        return Ok(v);
    }
    for line in body.lines() {
        if let Some(data) = line.strip_prefix("data:")
            && let Ok(v) = serde_json::from_str::<Value>(data.trim())
        {
            return Ok(v);
        }
    }
    bail!("unparseable external MCP response")
}

async fn rpc_call(
    server_cfg: &Value,
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value> {
    let transport = server_cfg
        .get("transport")
        .and_then(|v| v.as_str())
        .unwrap_or("stdio");
    match transport {
        "stdio" => stdio_rpc_session(server_cfg, method, params, timeout).await,
        "http" | "sse" => http_rpc_session(server_cfg, method, params, timeout).await,
        other => bail!("unsupported external MCP transport: {other}"),
    }
}

pub async fn discover_server_tools(server_cfg: &Value, timeout: Duration) -> Result<Vec<Value>> {
    let sid = server_cfg
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let sname = server_cfg
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(sid);
    let res = rpc_call(server_cfg, "tools/list", json!({}), timeout).await?;
    let raw_tools = res
        .get("tools")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut names = Vec::new();
    let mut out = Vec::new();
    for t in raw_tools {
        let Some(tname) = t.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let prefixed = format!("{sid}__{tname}");
        let desc = t.get("description").and_then(|v| v.as_str()).unwrap_or("");
        names.push(tname.to_string());
        out.push(json!({
            "name": prefixed,
            "description": format!("[{sname}] {desc}"),
            "inputSchema": t.get("inputSchema").cloned().unwrap_or_else(|| json!({"type": "object"})),
        }));
    }
    let enabled = server_cfg
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    ToolRegistry::register_external_tools(sid, &names, enabled, server_cfg.clone());
    Ok(out)
}

pub async fn list_external_tools(base_dir: &Path) -> Vec<Value> {
    let path = mcp_servers_file(base_dir);
    let mtime = fs::metadata(&path).ok().and_then(|m| m.modified().ok());
    {
        let c = CACHE.lock();
        if c.mtime == mtime
            && let Some(ts) = c.ts
            && ts.elapsed().as_secs_f64() < CACHE_TTL_SEC
        {
            return c.tools.clone();
        }
    }

    let servers = load_servers(base_dir);
    let mut all = Vec::new();
    for srv in servers {
        if !srv.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let sid = srv.get("id").and_then(|v| v.as_str()).unwrap_or("?");
        match discover_server_tools(&srv, Duration::from_secs(12)).await {
            Ok(tools) => all.extend(tools),
            Err(e) => {
                security::audit_log(base_dir, "mcp_bridge_error", &format!("server={sid} err={e}"));
            }
        }
    }

    let mut c = CACHE.lock();
    c.mtime = mtime;
    c.ts = Some(Instant::now());
    c.tools = all.clone();
    all
}

pub async fn call_external_tool(
    base_dir: &Path,
    prefixed_name: &str,
    arguments: &mut Map<String, Value>,
) -> Result<Value> {
    let Some((sid, orig_name)) = parse_external_tool_name(base_dir, prefixed_name) else {
        bail!("External MCP tool not found or server disabled: {prefixed_name}");
    };
    let cfg_val = config::load_from(base_dir, false);
    let (ok, reason) = security::check_access_scope(prefixed_name, arguments, &cfg_val);
    if !ok {
        bail!("{reason}");
    }
    let servers = load_servers(base_dir);
    let Some(srv) = servers
        .into_iter()
        .find(|s| s.get("id").and_then(|v| v.as_str()) == Some(&sid))
    else {
        bail!("External MCP server not found: {sid}");
    };
    security::audit_log(
        base_dir,
        "external_mcp_call",
        &format!("server={sid} tool={orig_name}"),
    );
    let mut res = rpc_call(
        &srv,
        "tools/call",
        json!({ "name": orig_name, "arguments": Value::Object(arguments.clone()) }),
        Duration::from_secs(60),
    )
    .await?;

    if let Some(arr) = res.get_mut("content").and_then(|v| v.as_array_mut()) {
        for item in arr {
            if let Some(txt) = item.get("text").and_then(|v| v.as_str()).map(|s| s.to_string()) {
                item["text"] = json!(security::sanitize_output(base_dir, &txt));
            }
        }
    }
    Ok(res)
}

pub async fn test_server_connection(server_cfg: &Value, timeout: Duration) -> Value {
    let t0 = Instant::now();
    match discover_server_tools(server_cfg, timeout).await {
        Ok(tools) => {
            let names: Vec<String> = tools
                .iter()
                .take(50)
                .filter_map(|t| t.get("name").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .collect();
            json!({
                "ok": true,
                "elapsed_ms": t0.elapsed().as_millis() as u64,
                "tool_count": tools.len(),
                "tools": names,
            })
        }
        Err(e) => json!({
            "ok": false,
            "error": e.to_string(),
        }),
    }
}

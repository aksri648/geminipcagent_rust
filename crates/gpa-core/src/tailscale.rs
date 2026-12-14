use crate::config;
use crate::platform;
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const ALLOWED_HTTPS_PORTS: &[i64] = &[443, 8443, 10000];

pub fn validate_https_port(port: i64) -> Result<i64> {
    if ALLOWED_HTTPS_PORTS.contains(&port) {
        Ok(port)
    } else {
        bail!("Invalid Tailscale HTTPS port {port}: must be 443, 8443, or 10000")
    }
}

pub fn validate_expose(expose: &str) -> Result<&'static str> {
    match expose.trim().to_ascii_lowercase().as_str() {
        "public" => Ok("public"),
        "private" => Ok("private"),
        other => bail!("Invalid Tailscale expose mode {other:?}: must be 'public' or 'private'"),
    }
}

pub fn format_public_url(hostname: &str, https_port: i64) -> String {
    let h = hostname.trim().trim_end_matches('.');
    if h.is_empty() {
        return String::new();
    }
    if https_port == 443 {
        format!("https://{h}")
    } else {
        format!("https://{h}:{https_port}")
    }
}

pub fn find_tailscale() -> Option<PathBuf> {
    platform::find_binary(
        "tailscale",
        &[
            r"C:\Program Files\Tailscale\tailscale.exe",
            "/usr/bin/tailscale",
            "/usr/local/bin/tailscale",
        ],
    )
}

fn extract_local_target_port(proxy_value: &str) -> Option<i64> {
    let v = proxy_value.trim();
    if let Ok(p) = v.parse::<i64>() {
        return Some(p);
    }
    let after = v.split("://").nth(1).unwrap_or(v);
    let hostport = after.split('/').next().unwrap_or(after);
    hostport.rsplit(':').next().and_then(|s| s.parse::<i64>().ok())
}

fn split_web_key(key: &str) -> (String, i64) {
    if let Some((h, ps)) = key.rsplit_once(':')
        && let Ok(p) = ps.parse::<i64>()
    {
        return (h.to_string(), p);
    }
    (key.to_string(), 443)
}

pub fn parse_tailscale_serve_json(data: &Value) -> Vec<Value> {
    let mut mappings = Vec::new();
    let web = data.get("Web").and_then(|v| v.as_object());
    let allow_funnel = data.get("AllowFunnel").and_then(|v| v.as_object());
    if let Some(wmap) = web {
        for (key, cfg) in wmap {
            let (host, port) = split_web_key(key);
            let is_public = allow_funnel
                .and_then(|af| af.get(key))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let expose = if is_public { "public" } else { "private" };
            let handlers = cfg.get("Handlers").and_then(|v| v.as_object());
            if let Some(hmap) = handlers {
                for (path, hobj) in hmap {
                    let proxy = hobj.get("Proxy").and_then(|v| v.as_str()).unwrap_or("");
                    let target_port = extract_local_target_port(proxy);
                    mappings.push(json!({
                        "key": key,
                        "host": host,
                        "https_port": port,
                        "path": path,
                        "proxy": proxy,
                        "target_port": target_port,
                        "expose": expose,
                        "public": is_public,
                    }));
                }
            }
        }
    }
    mappings
}

pub fn is_agent_owned_mapping(mapping: &Value, target_port: i64) -> bool {
    mapping.get("target_port").and_then(|v| v.as_i64()) == Some(target_port)
        && mapping.get("path").and_then(|v| v.as_str()) == Some("/")
}

pub fn inspect_tailscale_ports(
    serve_json: &Value,
    desired_https_port: i64,
    target_port: i64,
    desired_expose: &str,
    force_overwrite: bool,
) -> Value {
    let mappings = parse_tailscale_serve_json(serve_json);
    let mut occupied = Vec::new();
    let mut active_agent_mapping = Value::Null;
    let mut existing_mapping = Value::Null;
    let mut conflict = false;
    let mut conflict_reason = String::new();
    let mut private_serve_protected = false;

    for m in &mappings {
        let p = m.get("https_port").and_then(|v| v.as_i64()).unwrap_or(0);
        if !occupied.contains(&p) {
            occupied.push(p);
        }
        if p == desired_https_port {
            existing_mapping = m.clone();
            if is_agent_owned_mapping(m, target_port) {
                active_agent_mapping = m.clone();
            } else {
                conflict = true;
                let exp = m.get("expose").and_then(|v| v.as_str()).unwrap_or("private");
                if exp == "private" && desired_expose == "public" && !force_overwrite {
                    private_serve_protected = true;
                    conflict_reason = format!(
                        "Port {desired_https_port} has an existing private tailscale serve mapping ({}) — protected unless force_overwrite=true.",
                        m.get("proxy").and_then(|v| v.as_str()).unwrap_or("")
                    );
                } else {
                    conflict_reason = format!(
                        "Port {desired_https_port} is already mapped to {}.",
                        m.get("proxy").and_then(|v| v.as_str()).unwrap_or("")
                    );
                }
            }
        }
    }

    let available_ports: Vec<i64> = ALLOWED_HTTPS_PORTS
        .iter()
        .copied()
        .filter(|p| !occupied.contains(p))
        .collect();
    let all_ports_occupied = available_ports.is_empty();
    let port_status = if !active_agent_mapping.is_null() {
        "agent_active"
    } else if conflict {
        "conflict"
    } else {
        "free"
    };

    json!({
        "desired_https_port": desired_https_port,
        "target_port": target_port,
        "desired_expose": desired_expose,
        "port_status": port_status,
        "conflict": conflict,
        "conflict_reason": conflict_reason,
        "private_serve_protected": private_serve_protected,
        "all_ports_occupied": all_ports_occupied,
        "available_ports": available_ports,
        "existing_mapping": existing_mapping,
        "active_agent_mapping": active_agent_mapping,
        "mappings": mappings,
    })
}

fn run_cli(ts_bin: &Path, args: &[&str]) -> (i32, String, String) {
    match Command::new(ts_bin).args(args).output() {
        Ok(o) => (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        ),
        Err(e) => (-1, String::new(), e.to_string()),
    }
}

pub fn query_serve_json(ts_bin: &Path) -> Value {
    let mut merged = json!({ "Web": {}, "AllowFunnel": {} });
    for sub in ["serve", "funnel"] {
        let (rc, out, _) = run_cli(ts_bin, &[sub, "status", "--json"]);
        if rc == 0
            && let Ok(v) = serde_json::from_str::<Value>(&out)
        {
            if let Some(w) = v.get("Web").and_then(|x| x.as_object())
                && let Some(mw) = merged["Web"].as_object_mut()
            {
                for (k, val) in w {
                    mw.insert(k.clone(), val.clone());
                }
            }
            if let Some(af) = v.get("AllowFunnel").and_then(|x| x.as_object())
                && let Some(maf) = merged["AllowFunnel"].as_object_mut()
            {
                for (k, val) in af {
                    maf.insert(k.clone(), val.clone());
                }
            }
        }
    }
    merged
}

pub fn query_dns_name(ts_bin: &Path) -> String {
    let (rc, out, _) = run_cli(ts_bin, &["status", "--json"]);
    if rc == 0
        && let Ok(v) = serde_json::from_str::<Value>(&out)
        && let Some(dns) = v.pointer("/Self/DNSName").and_then(|x| x.as_str())
    {
        return dns.trim().trim_end_matches('.').to_string();
    }
    String::new()
}

pub fn get_live_status(base: &Path) -> Value {
    let cfg_val = config::load_from(base, false);
    let mode = config::get_str(&cfg_val, "tunnel.mode", "tailscale");
    let desired_https_port = config::get_i64(&cfg_val, "tunnel.https_port", 443);
    let target_port = config::get_i64(&cfg_val, "tunnel.target_port", 8767);
    let desired_expose = config::get_str(&cfg_val, "tunnel.expose", "private");
    let force_overwrite = config::get_bool(&cfg_val, "tunnel.force_overwrite", false);

    if mode != "tailscale" {
        return json!({
            "available": false,
            "mode": mode,
            "desired_https_port": desired_https_port,
            "target_port": target_port,
            "desired_expose": desired_expose,
            "force_overwrite": force_overwrite,
            "reason": format!("tunnel.mode is '{mode}', not 'tailscale'"),
        });
    }
    let Some(ts_bin) = find_tailscale() else {
        return json!({
            "available": false,
            "mode": mode,
            "desired_https_port": desired_https_port,
            "target_port": target_port,
            "desired_expose": desired_expose,
            "force_overwrite": force_overwrite,
            "reason": "tailscale CLI not installed or not on PATH",
        });
    };

    let serve_json = query_serve_json(&ts_bin);
    let dns_name = query_dns_name(&ts_bin);
    let mut info = inspect_tailscale_ports(
        &serve_json,
        desired_https_port,
        target_port,
        &desired_expose,
        force_overwrite,
    );
    info["available"] = json!(true);
    info["mode"] = json!(mode);
    info["force_overwrite"] = json!(force_overwrite);
    info["dns_name"] = json!(dns_name);
    info["public_url"] = json!(format_public_url(&dns_name, desired_https_port));
    info["error"] = Value::Null;
    info
}

pub fn build_spawn_cmd(
    ts_bin: &Path,
    target_port: i64,
    expose: &str,
    https_port: i64,
) -> Result<Vec<String>> {
    let port = validate_https_port(https_port)?;
    let exp = validate_expose(expose)?;
    let sub = if exp == "public" { "funnel" } else { "serve" };
    let mut cmd = vec![
        ts_bin.to_string_lossy().into_owned(),
        sub.to_string(),
        "--bg".to_string(),
    ];
    if port != 443 {
        cmd.push(format!("--https={port}"));
    }
    cmd.push(target_port.to_string());
    Ok(cmd)
}

pub fn safe_apply_tunnel(base: &Path) -> Result<Value> {
    let cfg_val = config::load_from(base, false);
    let target_port = config::get_i64(&cfg_val, "tunnel.target_port", 8767);
    let https_port = validate_https_port(config::get_i64(&cfg_val, "tunnel.https_port", 443))?;
    let expose = validate_expose(&config::get_str(&cfg_val, "tunnel.expose", "private"))?;
    let force_ow = config::get_bool(&cfg_val, "tunnel.force_overwrite", false);
    let ts_bin = find_tailscale().ok_or_else(|| anyhow::anyhow!("tailscale CLI not found"))?;
    let serve_json = query_serve_json(&ts_bin);
    let insp = inspect_tailscale_ports(&serve_json, https_port, target_port, expose, force_ow);
    if insp.get("conflict").and_then(|v| v.as_bool()).unwrap_or(false) && !force_ow {
        bail!(
            "{}",
            insp.get("conflict_reason")
                .and_then(|v| v.as_str())
                .unwrap_or("Port conflict detected")
        );
    }
    let argv = build_spawn_cmd(&ts_bin, target_port, expose, https_port)?;
    let (rc, out, err) = run_cli(
        Path::new(&argv[0]),
        &argv[1..].iter().map(|s| s.as_str()).collect::<Vec<_>>(),
    );
    if rc != 0 {
        bail!("tailscale {expose} failed (exit={rc}): {err} {out}");
    }
    let dns = query_dns_name(&ts_bin);
    let pub_url = format_public_url(&dns, https_port);
    if !pub_url.is_empty() {
        let _ = std::fs::write(base.join("public-url.txt"), format!("{pub_url}\n"));
    }
    Ok(json!({ "ok": true, "public_url": pub_url, "stdout": out.trim() }))
}

pub fn safe_teardown_tunnel(base: &Path) -> Result<Value> {
    let cfg_val = config::load_from(base, false);
    let target_port = config::get_i64(&cfg_val, "tunnel.target_port", 8767);
    let ts_bin = find_tailscale().ok_or_else(|| anyhow::anyhow!("tailscale CLI not found"))?;
    let serve_json = query_serve_json(&ts_bin);
    let mappings = parse_tailscale_serve_json(&serve_json);
    let mut removed = 0;
    for m in mappings {
        if is_agent_owned_mapping(&m, target_port) {
            let sub = if m.get("public").and_then(|v| v.as_bool()).unwrap_or(false) {
                "funnel"
            } else {
                "serve"
            };
            let hp = m.get("https_port").and_then(|v| v.as_i64()).unwrap_or(443);
            let hp_flag = format!("--https={hp}");
            let (rc, _, _) = if hp == 443 {
                run_cli(&ts_bin, &[sub, "--https=443", "off"])
            } else {
                run_cli(&ts_bin, &[sub, &hp_flag, "off"])
            };
            if rc == 0 {
                removed += 1;
            }
        }
    }
    Ok(json!({ "ok": true, "removed": removed }))
}

pub fn run_tailscale_cli(base: &Path, args: &[String]) -> Result<()> {
    match args.first().map(|s| s.as_str()).unwrap_or("status") {
        "apply" => {
            println!("{}", serde_json::to_string_pretty(&safe_apply_tunnel(base)?)?);
        }
        "teardown" | "off" => {
            println!("{}", serde_json::to_string_pretty(&safe_teardown_tunnel(base)?)?);
        }
        _ => {
            println!("{}", serde_json::to_string_pretty(&get_live_status(base))?);
        }
    }
    Ok(())
}

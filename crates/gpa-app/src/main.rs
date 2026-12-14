#[cfg(feature = "gui")]
mod charts;
#[cfg(feature = "gui")]
mod gui;
#[cfg(feature = "gui")]
mod gui_views;
#[cfg(feature = "gui")]
mod text_input;
#[cfg(feature = "gui")]
mod theme;

use anyhow::Result;
use gpa_core::{
    admin_server, config, doctor, lifecycle, mcp_server, oauth, platform, release_gate, tailscale,
    watchdog,
};
use std::path::PathBuf;

fn extract_base_dir(args: &[String]) -> (Option<PathBuf>, Vec<String>) {
    let mut base_dir = None;
    let mut remaining = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--base-dir" {
            if let Some(val) = args.get(i + 1) {
                base_dir = Some(PathBuf::from(val));
                i += 2;
                continue;
            }
            eprintln!("ERROR: --base-dir requires a path argument.");
            std::process::exit(1);
        } else if let Some(val) = args[i].strip_prefix("--base-dir=") {
            base_dir = Some(PathBuf::from(val));
            i += 1;
            continue;
        }
        remaining.push(args[i].clone());
        i += 1;
    }
    (base_dir, remaining)
}

fn find_flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn print_help() {
    println!(
        "Gemini PC Agent v{} (Rust + GPUI)\n\n\
Usage: gemini-pc-agent [SUBCOMMAND] [OPTIONS]\n\n\
Subcommands:\n\
  gui                                Launch native GPUI desktop dashboard (default)\n\
  server [--port P] [--host H]       Run MCP server (default 127.0.0.1:8767)\n\
  admin  [--port P]                  Run local HTTP/Web Admin Dashboard (default 127.0.0.1:8768)\n\
  watchdog                           Run watchdog supervisor + scheduler + maintenance\n\
  start | stop | restart | status    Manage background agent lifecycle\n\
  new-token [--admin] [--force]      Generate or rotate MCP/Admin token\n\
  config [init|get KEY|set KEY VAL]  Manage config.json without Python\n\
  autostart [status|enable|disable]  Manage user login autostart\n\
  oauth [--set-password|--clear-password|--status]\n\
  tailscale [status|apply|teardown]\n\
  doctor [--json] [--bundle [--output PATH]]\n\
  release-gate [--tag TAG]\n\n\
Global options:\n\
  --base-dir PATH                    Override repository/data directory",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(feature = "gui")]
fn run_gui(base_dir: PathBuf) {
    use gpui::{App, AppContext as _, Bounds, TaskExt as _, WindowBounds, WindowOptions, px, size};
    use gpui_platform::application;
    application().run(move |cx: &mut App| {
        text_input::register_key_bindings(cx);
        let bounds = Bounds::centered(None, size(px(1280.0), px(820.0)), cx);
        let bd = base_dir.clone();
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                ..Default::default()
            },
            move |_, cx| cx.new(|cx| gui::GpaApp::new(bd.clone(), cx)),
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}

#[cfg(not(feature = "gui"))]
fn run_gui(_base_dir: PathBuf) {
    eprintln!("ERROR: binary was built without the 'gui' feature.");
    std::process::exit(1);
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return Ok(());
    }
    let (base_dir_opt, args) = extract_base_dir(&args);
    let base_dir = base_dir_opt.unwrap_or_else(config::base_dir);
    let sub = args.first().map(|s| s.as_str()).unwrap_or("gui");
    let rest = if args.is_empty() || sub.starts_with('-') {
        &args[..]
    } else {
        &args[1..]
    };

    match sub {
        "gui" => {
            run_gui(base_dir);
            Ok(())
        }
        "server" => {
            let port = find_flag_value(rest, "--port").and_then(|s| s.parse::<u16>().ok());
            let host = find_flag_value(rest, "--host");
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(mcp_server::run_mcp_server(base_dir, port, host))
        }
        "admin" => {
            let port = find_flag_value(rest, "--port").and_then(|s| s.parse::<u16>().ok());
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(admin_server::run_admin_server(base_dir, port))
        }
        "watchdog" => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(watchdog::run_watchdog(base_dir))
        }
        "start" => {
            println!("{}", lifecycle::start_agent(&base_dir)?);
            Ok(())
        }
        "stop" => {
            println!("{}", lifecycle::stop_agent(&base_dir)?);
            Ok(())
        }
        "restart" => {
            let _ = lifecycle::stop_agent(&base_dir);
            println!("{}", lifecycle::start_agent(&base_dir)?);
            Ok(())
        }
        "status" => {
            println!(
                "{}",
                serde_json::to_string_pretty(&lifecycle::status_summary(&base_dir))?
            );
            Ok(())
        }
        "new-token" => {
            let is_admin = rest.iter().any(|a| a == "--admin");
            let force = rest.iter().any(|a| a == "--force");
            let tok = lifecycle::rotate_token_file(&base_dir, is_admin, force)?;
            println!(
                "Rotated {} ({} chars).",
                if is_admin { "admin-token.txt" } else { "secret-token.txt" },
                tok.len()
            );
            Ok(())
        }
        "config" => {
            let action = rest.first().map(|s| s.as_str()).unwrap_or("get");
            match action {
                "init" => {
                    let path = config::config_file(&base_dir);
                    if !path.is_file() {
                        config::save_to(&base_dir, &config::default_config())?;
                        println!("Initialized {}", path.display());
                    } else {
                        println!("Exists: {}", path.display());
                    }
                }
                "get" => {
                    let cfg_val = config::load_from(&base_dir, false);
                    if let Some(key) = rest.get(1) {
                        match config::get_value(&cfg_val, key) {
                            Some(serde_json::Value::String(s)) => println!("{s}"),
                            Some(v) => println!("{}", serde_json::to_string(v)?),
                            None => std::process::exit(1),
                        }
                    } else {
                        println!("{}", serde_json::to_string_pretty(&config::get_redacted(&base_dir))?);
                    }
                }
                "set" => {
                    let (Some(key), Some(raw_val)) = (rest.get(1), rest.get(2)) else {
                        eprintln!("Usage: gemini-pc-agent config set <dotted.key> <value>");
                        std::process::exit(1);
                    };
                    let val = serde_json::from_str::<serde_json::Value>(raw_val)
                        .unwrap_or_else(|_| serde_json::Value::String(raw_val.clone()));
                    config::set_value_in(&base_dir, key, val)?;
                }
                other => {
                    eprintln!("Unknown config action: {other} (expected init|get|set)");
                    std::process::exit(1);
                }
            }
            Ok(())
        }
        "autostart" => {
            let action = rest.first().map(|s| s.as_str()).unwrap_or("status");
            let res = match action {
                "enable" => platform::set_autostart(&base_dir, true)?,
                "disable" => platform::set_autostart(&base_dir, false)?,
                "status" => platform::autostart_status(&base_dir),
                other => {
                    eprintln!("Unknown autostart action: {other} (expected status|enable|disable)");
                    std::process::exit(1);
                }
            };
            println!("{}", serde_json::to_string_pretty(&res)?);
            if matches!(action, "enable" | "disable")
                && !res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false)
            {
                std::process::exit(1);
            }
            Ok(())
        }
        "oauth" => oauth::run_oauth_cli(&base_dir, rest),
        "tailscale" => tailscale::run_tailscale_cli(&base_dir, rest),
        "doctor" => doctor::run_doctor_cli(&base_dir, rest),
        "release-gate" => release_gate::run_release_gate_cli(&base_dir, rest),
        other if other.starts_with('-') => {
            run_gui(base_dir);
            Ok(())
        }
        other => {
            eprintln!("Unknown subcommand: {other}");
            print_help();
            std::process::exit(1);
        }
    }
}

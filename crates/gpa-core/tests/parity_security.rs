use gpa_core::capabilities::{self, CapabilityProbeOptions};
use gpa_core::config;
use gpa_core::file_io;
use gpa_core::i18n;
use gpa_core::platform;
use gpa_core::profiles;
use gpa_core::release_gate;
use gpa_core::security;
use gpa_core::tool_registry::ToolRegistry;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_base(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gpa_test_{label}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn registry_has_all_62_builtins_and_fails_closed() {
    assert_eq!(ToolRegistry::builtin_count(), 62);
    assert!(!ToolRegistry::is_registered("nonexistent_evil_tool"));
    let cfg = config::default_config();
    assert_eq!(security::effective_policy("nonexistent_evil_tool", &cfg), "deny");
    assert_eq!(security::effective_policy("read_file", &cfg), "deny");
}

#[test]
fn capability_matrix_matches_python_parity() {
    let win = capabilities::detect_with_options(CapabilityProbeOptions {
        is_windows: true,
        is_linux: false,
        is_macos: false,
        display_server: "windows".into(),
        which: &|_| Some("/bin/true".into()),
        has_browser_bin: true,
        has_x11_input: true,
        autostart_backend: Some("windows_startup".into()),
    });
    assert_eq!(capabilities::filter_available_builtin_names(&win).len(), 62);

    let x11 = capabilities::detect_with_options(CapabilityProbeOptions {
        is_windows: false,
        is_linux: true,
        is_macos: false,
        display_server: "x11".into(),
        which: &|_| Some("/usr/bin/tool".into()),
        has_browser_bin: true,
        has_x11_input: true,
        autostart_backend: Some("systemd_user".into()),
    });
    assert_eq!(capabilities::filter_available_builtin_names(&x11).len(), 60);
    assert!(!capabilities::is_tool_available("inspect_ui", &x11).0);
    assert!(!capabilities::is_tool_available("click_element", &x11).0);

    let wayland = capabilities::detect_with_options(CapabilityProbeOptions {
        is_windows: false,
        is_linux: true,
        is_macos: false,
        display_server: "wayland".into(),
        which: &|_| Some("/usr/bin/tool".into()),
        has_browser_bin: true,
        has_x11_input: false,
        autostart_backend: Some("systemd_user".into()),
    });
    assert_eq!(capabilities::filter_available_builtin_names(&wayland).len(), 54);

    let headless = capabilities::detect_with_options(CapabilityProbeOptions {
        is_windows: false,
        is_linux: true,
        is_macos: false,
        display_server: "headless".into(),
        which: &|_| None,
        has_browser_bin: false,
        has_x11_input: false,
        autostart_backend: Some("systemd_user".into()),
    });
    assert_eq!(capabilities::filter_available_builtin_names(&headless).len(), 44);
}

#[test]
fn i18n_has_complete_82_keys_across_all_5_languages() {
    let keys = [
        "login_sub", "login_token_lbl", "login_token_ph", "login_totp_lbl", "login_remember_lbl",
        "dur_2h", "dur_24h", "dur_7d", "dur_30d", "login_btn",
        "nav_dashboard", "nav_approvals", "nav_tools", "nav_mcpext", "nav_security",
        "nav_workspace", "nav_gallery", "nav_prompts", "nav_tasks", "nav_settings",
        "nav_audit", "nav_logs",
        "btn_logout", "btn_start", "btn_restart", "btn_stop", "btn_emergency",
        "btn_refresh", "btn_save", "btn_reload", "btn_clear", "btn_check_pub",
        "card_mcp", "card_watchdog", "card_tunnel", "card_autostart", "card_cpu_ram",
        "card_disk", "card_live_audit",
        "tab_dashboard_title", "tab_dashboard_sub", "tab_approvals_title", "tab_approvals_sub",
        "tab_tools_title", "tab_tools_sub", "tab_mcpext_title", "tab_mcpext_sub",
        "tab_security_title", "tab_security_sub", "tab_gallery_title", "tab_gallery_sub",
        "tab_prompts_title", "tab_prompts_sub", "tab_tasks_title", "tab_tasks_sub",
        "tab_settings_title", "tab_settings_sub", "tab_audit_title", "tab_audit_sub",
        "tab_workspace_title", "tab_workspace_sub", "tab_logs_title", "tab_logs_sub",
        "ext_add_head", "ext_leg_id", "ext_leg_conn", "ext_save_btn", "ext_list_head",
        "scope_head", "scope_save_btn", "prof_head", "prof_save_btn", "prof_apply_btn",
        "sec_save_btn", "settings_save_btn", "settings_reset_btn",
        "sse_connecting", "sse_live", "sse_reconnecting",
        "upd_view_release", "upd_dismiss", "upd_available",
    ];
    assert_eq!(keys.len(), 82);
    for (lang, _) in i18n::SUPPORTED_LANGS {
        for k in keys {
            assert!(!i18n::t(lang, k).is_empty(), "missing key {k} for lang {lang}");
        }
    }
}

#[test]
fn path_protection_blocks_secrets_traversal_and_symlinks() {
    let base = temp_base("path");
    let proj = base.join("proj");
    fs::create_dir_all(&proj).unwrap();
    let cfg = config::default_config();

    assert!(!security::check_path_access(&base, "../etc/passwd", "read_file", &cfg).0);
    assert!(!security::check_path_access(&base, &base.join("secret-token.txt").to_string_lossy(), "read_file", &cfg).0);
    assert!(!security::check_path_access(&base, &base.join("config.json").to_string_lossy(), "write_file", &cfg).0);
    assert!(!security::check_path_access(&base, &base.join("logs/actions.log").to_string_lossy(), "read_file", &cfg).0);
    assert!(!security::check_path_access(&base, &proj.join(".env").to_string_lossy(), "read_file", &cfg).0);
    assert!(!security::check_path_access(&base, &proj.join("id_rsa").to_string_lossy(), "read_file", &cfg).0);
    assert!(!security::check_path_access(&base, "/etc/shadow", "read_file", &cfg).0);
    assert!(!security::check_path_access(&base, "/home/user/.ssh/config", "read_file", &cfg).0);

    // Normal project file allowed
    let good = proj.join("hello.rs");
    fs::write(&good, "fn main() {}\n").unwrap();
    assert!(security::check_path_access(&base, &good.to_string_lossy(), "read_file", &cfg).0);

    // Symlink escape blocked when target outside allowed_projects
    #[cfg(unix)]
    {
        let outside = temp_base("outside");
        let secret = outside.join("note.txt");
        fs::write(&secret, "secret").unwrap();
        let link = proj.join("escape_link");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        let mut scoped_cfg = cfg.clone();
        scoped_cfg["security"]["access_scope"]["allowed_projects"] = json!([proj.to_string_lossy()]);
        assert!(!security::check_path_access(&base, &link.to_string_lossy(), "read_file", &scoped_cfg).0);
        let _ = fs::remove_dir_all(&outside);
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn posix_and_windows_command_scope_guardrails() {
    #[cfg(unix)]
    {
        let projects = vec!["/tmp/proj".to_string()];
        assert!(!security::command_stays_in_projects("cat /etc/passwd", &projects).0);
        assert!(!security::command_stays_in_projects("ls ~/Desktop", &projects).0);
        assert!(security::command_stays_in_projects("ls /tmp/proj/src", &projects).0);
        assert!(security::command_stays_in_projects("curl https://example.com > /dev/null", &projects).0);
        assert!(!security::command_stays_in_projects("cd .. && ls", &projects).0);
    }
    #[cfg(windows)]
    {
        let projects = vec![r"C:\proj".to_string()];
        assert!(!security::command_stays_in_projects(r"type C:\Windows\System32\drivers\etc\hosts", &projects).0);
        assert!(!security::command_stays_in_projects(r"dir %USERPROFILE%\Desktop", &projects).0);
        assert!(security::command_stays_in_projects(r"dir C:\proj\src", &projects).0);
        assert!(!security::command_stays_in_projects("cd .. && dir", &projects).0);
    }

    let cfg = config::default_config();
    let base = temp_base("cmd");
    assert!(!security::check_command(&base, "rm -rf /", &cfg).0);
    assert!(!security::check_command(&base, "mkfs.ext4 /dev/sda1", &cfg).0);
    assert!(!security::check_command(&base, "diskpart", &cfg).0);
    assert!(security::check_command(&base, "echo hello", &cfg).0);

    // PowerShell backtick guard
    assert!(platform::detect_powershell_backtick_risk("Write-Output \"use `foo` here\"", "powershell").is_some());
    assert!(platform::detect_powershell_backtick_risk("Write-Output 'use `foo` here'", "powershell").is_none());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn secret_redaction_and_detection() {
    let base = temp_base("redact");
    fs::write(base.join("secret-token.txt"), "super_secret_agent_token_123456\n").unwrap();
    let gh = format!("ghp_{}", "A".repeat(24));
    let raw = format!("tok=super_secret_agent_token_123456 gh={gh}");
    assert!(security::detect_secret_reason(&base, &raw).is_some());
    let sanitized = security::sanitize_output(&base, &raw);
    assert!(!sanitized.contains("super_secret_agent_token_123456"));
    assert!(!sanitized.contains(&gh));
    assert!(sanitized.contains("[REDACTED]"));
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn file_io_encoding_and_strict_template_placeholders() {
    let base = temp_base("fileio");
    assert!(file_io::validate_text_encoding("base64").is_err());
    assert!(file_io::validate_text_encoding("hex").is_err());
    assert!(file_io::validate_text_encoding("rot13").is_err());
    assert!(file_io::validate_text_encoding("utf-8").is_ok());

    let mut cfg = config::default_config();
    cfg["features"]["template_placeholders"] = json!({
        "GPA_CUSTOM_ENV": "staging",
        "GPA_CUSTOM_SECRET": "nope"
    });
    let (rendered, used) =
        file_io::render_template_strict("url={{GPA_LOCAL_MCP_URL}} env={{GPA_CUSTOM_ENV}}", true, &cfg, &base).unwrap();
    assert!(rendered.contains("http://127.0.0.1:8767/mcp"));
    assert!(rendered.contains("staging"));
    assert_eq!(used.len(), 2);
    assert!(file_io::render_template_strict("{{GPA_CUSTOM_SECRET}}", true, &cfg, &base).is_err());
    assert!(file_io::render_template_strict("{{GPA_UNKNOWN}}", true, &cfg, &base).is_err());

    let target = base.join("out.txt");
    file_io::atomic_write_text(&target, "line1\r\nline2", "utf-8", false, true, Some(""), None).unwrap();
    assert_eq!(fs::read_to_string(&target).unwrap(), "line1\r\nline2");
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn config_migration_preview_consent_and_safe_recovery() {
    let base = temp_base("cfg");
    let cfg_path = base.join("config.json");
    fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&json!({
            "version": 1,
            "server": { "port": 8777 },
            "security": { "default_policy": "allow" }
        }))
        .unwrap(),
    )
    .unwrap();

    let loaded = config::load_from(&base, true);
    assert_eq!(loaded["_migration_pending"], json!(true));
    assert_eq!(loaded["security"]["default_policy"], json!("deny")); // fail-closed!

    let preview = config::get_migration_preview(&base).unwrap();
    let fp = preview["source_fingerprint"].as_str().unwrap().to_string();
    assert!(config::apply_migration_consent(&base, "accept", Some("wrong_fp")).is_err());
    let res = config::apply_migration_consent(&base, "accept", Some(&fp)).unwrap();
    assert_eq!(res["ok"], json!(true));
    let after = config::load_from(&base, true);
    assert_eq!(after["version"], json!(2));
    assert_eq!(after["server"]["port"], json!(8777));

    // Corrupt config enters Safe Recovery Mode
    fs::write(&cfg_path, "{broken json").unwrap();
    let rec = config::load_from(&base, true);
    assert_eq!(rec["_recovery_mode"], json!(true));
    assert_eq!(rec["security"]["default_policy"], json!("deny"));
    assert_eq!(rec["tunnel"]["mode"], json!("none"));
    assert_eq!(rec["admin"]["enabled"], json!(false));

    // Validation enforces admin.port != server.port and valid https_port
    let mut bad = config::default_config();
    bad["admin"]["port"] = json!(8767);
    assert!(config::validate(&mut bad).is_err());
    let mut bad2 = config::default_config();
    bad2["tunnel"]["https_port"] = json!(9999);
    assert!(config::validate(&mut bad2).is_err());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn undo_snapshot_diff_restore_and_totp() {
    let base = temp_base("undo");
    let f = base.join("doc.txt");
    fs::write(&f, "alpha\nbeta\n").unwrap();
    let cfg = config::default_config();
    let sid = security::snapshot_for_undo(&base, "write_file", &f.to_string_lossy(), "", &cfg).unwrap();
    fs::write(&f, "alpha\ngamma\n").unwrap();
    let diff = security::undo_diff(&base, &sid).unwrap();
    assert!(diff["diff"].as_str().unwrap().contains("-beta"));
    assert!(diff["diff"].as_str().unwrap().contains("+gamma"));
    security::restore_undo(&base, &sid).unwrap();
    assert_eq!(fs::read_to_string(&f).unwrap(), "alpha\nbeta\n");

    let secret = security::totp_generate_secret();
    let code = security::totp_code(&secret, None, 30, 6).unwrap();
    assert!(security::totp_verify(&secret, &code, 1));
    assert!(!security::totp_verify(&secret, "000000", 0) || code == "000000");

    // Profiles apply cleanly
    let prof_res = profiles::apply_profile(&base, "safe_coding").unwrap();
    assert!(prof_res.get("onboarding_notice").is_some());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn release_gate_validates_repo_root() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let res = release_gate::run_release_gate(&root, Some("v1.7.0"));
    assert_eq!(res["ok"], json!(true), "release_gate errors: {res}");
}

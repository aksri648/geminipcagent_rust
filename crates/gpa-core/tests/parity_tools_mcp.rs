use gpa_core::admin_server;
use gpa_core::config;
use gpa_core::mcp_server;
use gpa_core::security;
use gpa_core::tools;
use gpa_core::watchdog;
use http::StatusCode;
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::net::TcpListener;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_base(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gpa_tools_{label}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("admin-token.txt"), "admin_tok_tools_1234567890abcdef\n").unwrap();
    fs::write(dir.join("secret-token.txt"), "mcp_tok_tools_abcdef1234567890\n").unwrap();
    fs::write(dir.join("VERSION"), "1.7.0\n").unwrap();
    let mut cfg = config::default_config();
    cfg["security"]["default_policy"] = json!("allow");
    cfg["security"]["require_approval"] = json!(false);
    cfg["security"]["access_scope"]["mode"] = json!("full");
    config::save_to(&dir, &cfg).unwrap();
    dir
}

#[tokio::test]
async fn mcp_protocol_resources_prompts_and_builtin_tools_end_to_end() {
    let base = temp_base("e2e");
    let vault = std::env::temp_dir().join(format!("gpa_vault_{}", std::process::id()));
    let _ = fs::remove_dir_all(&vault);
    fs::create_dir_all(&vault).unwrap();

    let mut cfg = config::load_from(&base, true);
    cfg["features"]["obsidian_vault_dir"] = json!(vault.to_string_lossy());
    config::save_to(&base, &cfg).unwrap();

    // 1. Initialize
    let init = mcp_server::handle_jsonrpc(
        &base,
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
    )
    .await
    .unwrap();
    assert!(init["result"]["serverInfo"]["name"].is_string());

    // 2. Resources (all 4)
    let rlist = mcp_server::handle_jsonrpc(
        &base,
        &json!({"jsonrpc":"2.0","id":2,"method":"resources/list"}),
    )
    .await
    .unwrap();
    assert_eq!(rlist["result"]["resources"].as_array().unwrap().len(), 4);
    for uri in ["pc://system/summary", "pc://memory", "pc://logs/recent", "pc://agent/rules"] {
        let rr = mcp_server::handle_jsonrpc(
            &base,
            &json!({"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":uri}}),
        )
        .await
        .unwrap();
        assert!(rr["result"]["contents"][0]["text"].is_string(), "resource failed: {uri}");
    }

    // 3. Prompts (all 3)
    let plist = mcp_server::handle_jsonrpc(
        &base,
        &json!({"jsonrpc":"2.0","id":4,"method":"prompts/list"}),
    )
    .await
    .unwrap();
    assert_eq!(plist["result"]["prompts"].as_array().unwrap().len(), 3);
    for pn in ["agent_bootstrap", "daily_health_check", "safe_workspace_cleanup"] {
        let pg = mcp_server::handle_jsonrpc(
            &base,
            &json!({"jsonrpc":"2.0","id":5,"method":"prompts/get","params":{"name":pn}}),
        )
        .await
        .unwrap();
        assert!(pg["result"]["messages"][0]["content"]["text"].is_string());
    }

    // 4. File tools (write, read w/ line ranges, edit CRLF, template, list, search, move, delete)
    let work = std::env::temp_dir().join(format!("gpa_work_{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).unwrap();
    let f1 = work.join("note.txt");
    let f1s = f1.to_string_lossy().into_owned();

    let w = tools::call_tool_enforced(&base, "write_file", json!({"path": f1s, "content": "one\r\ntwo\r\nthree\r\n"})).await;
    assert_eq!(w["isError"], json!(false), "{w}");
    let r = tools::call_tool_enforced(&base, "read_file", json!({"path": f1s, "start_line": 2, "end_line": 2})).await;
    assert!(r["content"][0]["text"].as_str().unwrap().contains("2: two"));
    let e = tools::call_tool_enforced(&base, "edit_file", json!({"path": f1s, "old_text": "two\nthree", "new_text": "TWO\nTHREE"})).await;
    assert_eq!(e["isError"], json!(false), "{e}");
    assert_eq!(fs::read_to_string(&f1).unwrap(), "one\r\nTWO\r\nTHREE\r\n");

    let tf = work.join("tpl.txt");
    let wt = tools::call_tool_enforced(&base, "write_template_file", json!({"path": tf.to_string_lossy(), "template": "mcp={{GPA_LOCAL_MCP_URL}}"})).await;
    assert_eq!(wt["isError"], json!(false), "{wt}");
    assert!(fs::read_to_string(&tf).unwrap().contains("127.0.0.1:8767/mcp"));

    let ld = tools::call_tool_enforced(&base, "list_directory", json!({"path": work.to_string_lossy()})).await;
    assert!(ld["content"][0]["text"].as_str().unwrap().contains("note.txt"));

    let sf = tools::call_tool_enforced(&base, "search_files", json!({"query": "THREE", "root": work.to_string_lossy(), "search_content": true})).await;
    assert!(sf["content"][0]["text"].as_str().unwrap().contains("note.txt"));

    let f2 = work.join("moved.txt");
    let mv = tools::call_tool_enforced(&base, "move_path", json!({"source": f1s, "destination": f2.to_string_lossy()})).await;
    assert_eq!(mv["isError"], json!(false), "{mv}");
    assert!(f2.is_file());
    let del = tools::call_tool_enforced(&base, "delete_path", json!({"path": f2.to_string_lossy()})).await;
    assert_eq!(del["isError"], json!(false), "{del}");
    assert!(!f2.exists());

    // 5. Memory secret blocking & read
    let bad_mem = tools::call_tool_enforced(&base, "memory_write", json!({"content": "key=AIzaSyA123456789012345678901234567890"})).await;
    assert_eq!(bad_mem["isError"], json!(true));
    let ok_mem = tools::call_tool_enforced(&base, "memory_write", json!({"content": "User likes Rust+GPUI."})).await;
    assert_eq!(ok_mem["isError"], json!(false), "{ok_mem}");
    let rmem = tools::call_tool_enforced(&base, "memory_read", json!({})).await;
    assert!(rmem["content"][0]["text"].as_str().unwrap().contains("Rust+GPUI"));

    // 6. Obsidian vault confinement + CRUD
    let ow = tools::call_tool_enforced(&base, "obsidian_write", json!({"note_path": "Daily/test", "content": "# Hello\n#rust", "mode": "create"})).await;
    assert_eq!(ow["isError"], json!(false), "{ow}");
    let o_esc = tools::call_tool_enforced(&base, "obsidian_read", json!({"note_path": "../escape.md"})).await;
    assert_eq!(o_esc["isError"], json!(true));
    let ol = tools::call_tool_enforced(&base, "obsidian_list", json!({})).await;
    assert!(ol["content"][0]["text"].as_str().unwrap().contains("Daily/test.md"));
    let os = tools::call_tool_enforced(&base, "obsidian_search", json!({"query": "#rust"})).await;
    assert!(os["content"][0]["text"].as_str().unwrap().contains("Daily/test.md"));

    // 7. Context bootstrap
    let boot = tools::call_tool_enforced(&base, "agent_bootstrap", json!({})).await;
    assert_eq!(boot["isError"], json!(false), "{boot}");
    let boot_json: Value = serde_json::from_str(boot["content"][0]["text"].as_str().unwrap()).unwrap();
    assert!(boot_json["context_version"].as_str().unwrap().starts_with("ctx_1.7.0_"));

    // 8. run_command
    let cmd_res = tools::call_tool_enforced(&base, "run_command", json!({"command": "echo rust_gpui_ok"})).await;
    assert!(cmd_res["content"][0]["text"].as_str().unwrap().contains("rust_gpui_ok"));

    // 9. Git status against this repo
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let gs = tools::call_tool_enforced(&base, "git_status", json!({"repo_path": repo_root.to_string_lossy()})).await;
    assert_eq!(gs["isError"], json!(false));

    let _ = fs::remove_dir_all(&work);
    let _ = fs::remove_dir_all(&vault);
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn legacy_token_mode_and_admin_crud_endpoints() {
    let base = temp_base("legacy");
    // Test legacy bearer token middleware (including /<token>/mcp path stripping)
    unsafe {
        std::env::set_var("GEMINI_AGENT_TOKEN", "mcp_tok_tools_abcdef1234567890");
    }
    let mcp_app = mcp_server::build_mcp_router(Arc::new(base.clone()), Some("token"));
    let l1 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let a1 = l1.local_addr().unwrap();
    let t1 = tokio::spawn(async move {
        let _ = axum::serve(l1, mcp_app).await;
    });
    let cl = reqwest::Client::new();
    let r_bad = cl.post(format!("http://{a1}/mcp")).json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"})).send().await.unwrap();
    assert_eq!(r_bad.status(), StatusCode::UNAUTHORIZED);
    let r_prefix = cl.post(format!("http://{a1}/mcp_tok_tools_abcdef1234567890/mcp")).json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"})).send().await.unwrap();
    assert_eq!(r_prefix.status(), StatusCode::OK);
    let r_q = cl.post(format!("http://{a1}/mcp?token=mcp_tok_tools_abcdef1234567890")).json(&json!({"jsonrpc":"2.0","id":2,"method":"ping"})).send().await.unwrap();
    assert_eq!(r_q.status(), StatusCode::OK);
    t1.abort();

    // Admin extended CRUD via header token
    let adm_app = admin_server::build_admin_router(Arc::new(base.clone()), 8768);
    let l2 = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let a2 = l2.local_addr().unwrap();
    let t2 = tokio::spawn(async move {
        let _ = axum::serve(l2, adm_app).await;
    });
    let auth_hdr = "admin_tok_tools_1234567890abcdef";
    let origin = format!("http://{a2}");

    // Prompts CRUD
    let prm: Value = cl.post(format!("{origin}/api/prompts")).header("x-admin-token", auth_hdr).json(&json!({"title":"Daily","text":"Do check","tags":["ops"]})).send().await.unwrap().json().await.unwrap();
    let pid = prm["item"]["id"].as_str().unwrap().to_string();
    let plist: Value = cl.get(format!("{origin}/api/prompts")).header("x-admin-token", auth_hdr).send().await.unwrap().json().await.unwrap();
    assert_eq!(plist["items"].as_array().unwrap().len(), 1);
    let del_p = cl.delete(format!("{origin}/api/prompts/{pid}")).header("x-admin-token", auth_hdr).send().await.unwrap();
    assert_eq!(del_p.status(), StatusCode::OK);

    // Tasks HMAC creation + tamper detection
    let tsk: Value = cl.post(format!("{origin}/api/tasks")).header("x-admin-token", auth_hdr).json(&json!({"name":"Echo","command":"echo hi","interval_minutes":10})).send().await.unwrap().json().await.unwrap();
    assert!(tsk["item"]["hmac"].as_str().unwrap().len() == 64);
    let mut tampered = tsk["item"].clone();
    tampered["command"] = json!("echo EVIL");
    assert!(!watchdog::verify_task_hmac(&base, &tampered));
    assert!(watchdog::verify_task_hmac(&base, &tsk["item"]));

    // Templates CRUD
    let tpl: Value = cl.post(format!("{origin}/api/templates")).header("x-admin-token", auth_hdr).json(&json!({"name":"Greet","template":"echo {{who}}"})).send().await.unwrap().json().await.unwrap();
    assert_eq!(tpl["item"]["placeholders"], json!(["who"]));

    // External MCP server CRUD + toggle
    let ms: Value = cl.post(format!("{origin}/api/mcp-servers")).header("x-admin-token", auth_hdr).json(&json!({"id":"demo_srv","name":"Demo","transport":"stdio","command":"echo","enabled":false})).send().await.unwrap().json().await.unwrap();
    assert_eq!(ms["server"]["id"], json!("demo_srv"));
    let tog: Value = cl.post(format!("{origin}/api/mcp-servers/demo_srv/toggle")).header("x-admin-token", auth_hdr).send().await.unwrap().json().await.unwrap();
    assert_eq!(tog["server"]["enabled"], json!(true));

    // Audit CSV export
    security::audit_log(&base, "test_op", "detail,with,commas");
    let csv = cl.get(format!("{origin}/api/logs/audit?format=csv")).header("x-admin-token", auth_hdr).send().await.unwrap().text().await.unwrap();
    assert!(csv.starts_with("timestamp,tool,detail\n"));
    assert!(csv.contains("test_op"));

    // Static assets served from embedded fallback / web dir
    for asset in ["app.js", "style.css", "i18n.js"] {
        let r = cl.get(format!("{origin}/static/{asset}")).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK, "static {asset} failed");
    }

    t2.abort();
    let _ = fs::remove_dir_all(&base);
}

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use gpa_core::admin_server;
use gpa_core::browser;
use gpa_core::config;
use gpa_core::doctor;
use gpa_core::egress_proxy::{self, EgressProxy};
use gpa_core::mcp_server;
use gpa_core::oauth;
use gpa_core::tailscale;
use http::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_base(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "gpa_net_{label}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("admin-token.txt"), "test_admin_token_9876543210abcdef\n").unwrap();
    fs::write(dir.join("secret-token.txt"), "test_mcp_secret_token_abcdef123456\n").unwrap();
    fs::write(dir.join("VERSION"), "1.7.0\n").unwrap();
    let _ = config::save_to(&dir, &config::default_config());
    dir
}

#[test]
fn ssrf_cidr_blocklist_and_obfuscated_ipv4_defense() {
    let base = temp_base("ssrf");
    for blocked in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        assert!(egress_proxy::is_private_ip(ip), "expected blocked IP: {blocked}");
    }
    assert!(!egress_proxy::is_private_ip("93.184.216.34".parse().unwrap()));

    // Mixed public+private DNS rebinding rejected
    let mixed = |_h: &str, _p: u16| {
        Ok(vec![
            "93.184.216.34".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
        ])
    };
    assert!(egress_proxy::validate_destination_with_resolver("evil.example", 443, &mixed).is_err());

    // Obfuscated IPv4 literals decoded and blocked
    assert_eq!(browser::normalize_host("2130706433"), "127.0.0.1");
    assert_eq!(browser::normalize_host("0x7f000001"), "127.0.0.1");
    assert_eq!(browser::normalize_host("127.1"), "127.0.0.1");
    assert!(!browser::evaluate_url(&base, "http://2130706433:8080/", true, None).allowed);
    assert!(!browser::evaluate_url(&base, "http://user:pass@93.184.216.34/", true, None).allowed);
    assert!(browser::evaluate_url(&base, "http://127.0.0.1:8768/api/status", true, None).allowed);
    assert!(browser::evaluate_url(&base, "http://127.0.0.1:8767/health", true, None).allowed);
    assert!(!browser::evaluate_url(&base, "http://127.0.0.1:8767/mcp", true, None).allowed);

    let red = browser::sanitize_url_for_log("https://example.com/a?api_key=SECRET123&ok=1#frag");
    assert!(!red.contains("SECRET123"));
    assert!(!red.contains("#frag"));
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn egress_proxy_enforces_framing_and_blocks_loopback_connect() {
    let proxy = EgressProxy::start("127.0.0.1", 0).await.unwrap();
    let port = proxy.port();

    // CONNECT to loopback must be 403
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(b"CONNECT 127.0.0.1:8767 HTTP/1.1\r\nHost: 127.0.0.1:8767\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    let n = s.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 403"));

    // Transfer-Encoding must be 501
    let mut s2 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s2.write_all(b"POST http://93.184.216.34/ HTTP/1.1\r\nHost: 93.184.216.34\r\nTransfer-Encoding: chunked\r\n\r\n")
        .await
        .unwrap();
    let n2 = s2.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n2]).starts_with("HTTP/1.1 501"));

    // Ambiguous TE + CL must be 400
    let mut s3 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s3.write_all(b"POST http://93.184.216.34/ HTTP/1.1\r\nHost: 93.184.216.34\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n")
        .await
        .unwrap();
    let n3 = s3.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n3]).starts_with("HTTP/1.1 400"));

    proxy.stop().await;
}

#[tokio::test]
async fn oauth21_pkce_full_flow_and_replay_revocation() {
    let base = temp_base("oauth");
    let app = mcp_server::build_mcp_router(Arc::new(base.clone()), Some("oauth"));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let origin = format!("http://{addr}");
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Metadata discovery
    let meta: Value = client
        .get(format!("{origin}/.well-known/oauth-protected-resource/mcp"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(meta["scopes_supported"], json!(["mcp:tools"]));

    // Unauth /mcp returns 401 with WWW-Authenticate
    let unauth = client
        .post(format!("{origin}/mcp"))
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert!(unauth.headers().contains_key("www-authenticate"));

    // DCR
    let dcr: Value = client
        .post(format!("{origin}/oauth/register"))
        .json(&json!({
            "client_name": "ParityTest",
            "redirect_uris": ["http://127.0.0.1:9999/cb"],
            "token_endpoint_auth_method": "none"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cid = dcr["client_id"].as_str().unwrap().to_string();

    // PKCE S256
    let verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH";
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let challenge = B64URL.encode(hasher.finalize());

    let get_auth = client
        .get(format!(
            "{origin}/oauth/authorize?client_id={cid}&redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcb&response_type=code&code_challenge={challenge}&code_challenge_method=S256&state=xyz"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(get_auth.status(), StatusCode::OK);
    let cookie = get_auth
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let csrf = cookie.split('=').nth(1).unwrap().to_string();

    // Approve consent
    let post_auth = client
        .post(format!("{origin}/oauth/authorize"))
        .header("cookie", &cookie)
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("client_id", cid.as_str()),
            ("redirect_uri", "http://127.0.0.1:9999/cb"),
            ("response_type", "code"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("state", "xyz"),
            ("password", "test_admin_token_9876543210abcdef"),
            ("decision", "approve"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(post_auth.status(), StatusCode::SEE_OTHER);
    let loc = post_auth.headers().get("location").unwrap().to_str().unwrap();
    let parsed_loc = url::Url::parse(loc).unwrap();
    let code = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    assert!(loc.contains("iss="));

    // Token exchange
    let tok: Value = client
        .post(format!("{origin}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", cid.as_str()),
            ("code", code.as_str()),
            ("redirect_uri", "http://127.0.0.1:9999/cb"),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let at = tok["access_token"].as_str().unwrap().to_string();
    let rt1 = tok["refresh_token"].as_str().unwrap().to_string();

    // Call /mcp with valid OAuth Bearer token
    let rpc: Value = client
        .post(format!("{origin}/mcp"))
        .bearer_auth(&at)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(rpc.get("result").is_some());

    // Stateless GET /mcp -> 405
    let get_mcp = client
        .get(format!("{origin}/mcp"))
        .bearer_auth(&at)
        .send()
        .await
        .unwrap();
    assert_eq!(get_mcp.status(), StatusCode::METHOD_NOT_ALLOWED);

    // Rotate refresh token + grace hit
    let rot1: Value = client
        .post(format!("{origin}/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", cid.as_str()),
            ("refresh_token", rt1.as_str()),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rt2 = rot1["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(rt1, rt2);
    let grace: Value = client
        .post(format!("{origin}/oauth/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", cid.as_str()),
            ("refresh_token", rt1.as_str()),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(grace["refresh_token"], json!(rt2));

    // Auth code replay revokes the grant family
    let replay = client
        .post(format!("{origin}/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", cid.as_str()),
            ("code", code.as_str()),
            ("redirect_uri", "http://127.0.0.1:9999/cb"),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    let after_revoke = client
        .post(format!("{origin}/mcp"))
        .bearer_auth(&at)
        .json(&json!({"jsonrpc":"2.0","id":2,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(after_revoke.status(), StatusCode::UNAUTHORIZED);

    // PBKDF2 password test
    oauth::set_password(&base, "CorrectHorseBattery99!").unwrap();
    assert!(oauth::verify_login_credential(&base, "CorrectHorseBattery99!"));
    assert!(!oauth::verify_login_credential(&base, "wrongpassword"));

    srv.abort();
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
async fn admin_server_auth_csrf_crud_and_doctor_tailscale() {
    let base = temp_base("admin");
    let app = admin_server::build_admin_router(Arc::new(base.clone()), 8768);
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let origin = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Static embedded web UI + security headers
    let idx = client.get(format!("{origin}/")).send().await.unwrap();
    assert_eq!(idx.status(), StatusCode::OK);
    assert_eq!(idx.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(idx.headers().get("x-content-type-options").unwrap(), "nosniff");

    // Login -> cookie + CSRF
    let login = client
        .post(format!("{origin}/api/login"))
        .json(&json!({"token": "test_admin_token_9876543210abcdef", "remember_minutes": 120}))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = login
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let ljson: Value = login.json().await.unwrap();
    let csrf = ljson["csrf_token"].as_str().unwrap().to_string();

    // Mutating cookie request without CSRF -> 403
    let no_csrf = client
        .put(format!("{origin}/api/tools/policy"))
        .header("cookie", &cookie)
        .json(&json!({"tool": "read_file", "policy": "allow"}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // With CSRF -> 200
    let ok_pol = client
        .put(format!("{origin}/api/tools/policy"))
        .header("cookie", &cookie)
        .header("x-csrf-token", &csrf)
        .json(&json!({"tool": "read_file", "policy": "allow"}))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_pol.status(), StatusCode::OK);

    // Emergency dry_run
    let em: Value = client
        .post(format!("{origin}/api/control/emergency"))
        .header("cookie", &cookie)
        .header("x-csrf-token", &csrf)
        .json(&json!({"dry_run": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(em["dry_run"], json!(true));

    // Tailscale serve JSON conflict inspection
    let ts_json = json!({
        "Web": {
            "host.ts.net:443": {
                "Handlers": { "/": { "Proxy": "http://127.0.0.1:9999" } }
            }
        },
        "AllowFunnel": { "host.ts.net:443": false }
    });
    let insp = tailscale::inspect_tailscale_ports(&ts_json, 443, 8767, "public", false);
    assert_eq!(insp["conflict"], json!(true));
    assert_eq!(insp["private_serve_protected"], json!(true));

    // Doctor & diagnostic bundle zip
    let doc = doctor::run_doctor(&base);
    assert!(doc["checks"].as_array().unwrap().len() >= 10);
    let zip_p = doctor::write_diagnostic_bundle(&base, None).unwrap();
    assert!(zip_p.is_file());
    let zbytes = fs::read(&zip_p).unwrap();
    assert_eq!(&zbytes[..4], b"PK\x03\x04");

    srv.abort();
    let _ = fs::remove_dir_all(&base);
}

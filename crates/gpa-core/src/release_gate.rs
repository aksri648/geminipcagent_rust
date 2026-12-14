use crate::config;
use anyhow::Result;
use regex::Regex;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

const REQUIRED_CONFIG_SECTIONS: &[&str] = &[
    "server", "tunnel", "auth", "admin", "security", "features", "logging",
];
const REQUIRED_SHELL_SCRIPTS: &[&str] = &[
    "install.sh",
    "setup.sh",
    "start.sh",
    "new-token.sh",
    "install-autostart.sh",
];

static SEMVER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d+\.\d+\.\d+(?:-(?:rc|alpha|beta)\.\d+)?$").unwrap());
static CONFLICT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^(?:<{7}|>{7}|={7})(?:\s|$)").unwrap());

pub fn run_release_gate(base_dir: &Path, tag: Option<&str>) -> Value {
    let mut errors = Vec::new();

    // 1. config.example.json
    let cfg_ex = base_dir.join("config.example.json");
    match fs::read_to_string(&cfg_ex).and_then(|t| {
        serde_json::from_str::<Value>(&t)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }) {
        Ok(v) => {
            for sec in REQUIRED_CONFIG_SECTIONS {
                if !v.get(*sec).map(|x| x.is_object()).unwrap_or(false) {
                    errors.push(format!("config.example.json missing section '{sec}'"));
                }
            }
        }
        Err(e) => errors.push(format!("config.example.json invalid: {e}")),
    }

    // 2. Shell scripts exist and have no merge conflicts
    for s in REQUIRED_SHELL_SCRIPTS {
        let sp = base_dir.join(s);
        if !sp.is_file() {
            errors.push(format!("Missing required shell script: {s}"));
        } else if let Ok(txt) = fs::read_to_string(&sp)
            && CONFLICT_RE.is_match(&txt)
        {
            errors.push(format!("Merge conflict marker found in {s}"));
        }
    }

    // 3. VERSION & optional tag
    let ver = config::get_app_version(base_dir);
    if !SEMVER_RE.is_match(&ver) {
        errors.push(format!("VERSION '{ver}' is not valid semver"));
    }
    if let Some(t) = tag {
        let norm = t.strip_prefix('v').unwrap_or(t);
        if norm != ver {
            errors.push(format!("Tag '{t}' does not match VERSION '{ver}'"));
        }
    }

    // 4. Rust workspace Cargo.toml sanity
    let cargo_toml = base_dir.join("Cargo.toml");
    if !cargo_toml.is_file() {
        errors.push("Missing Cargo.toml at workspace root".to_string());
    }

    // 5. Release workflow exists
    let rel_wf = base_dir.join(".github/workflows/release.yml");
    if !rel_wf.is_file() {
        errors.push("Missing .github/workflows/release.yml".to_string());
    }

    json!({
        "ok": errors.is_empty(),
        "version": ver,
        "errors": errors,
    })
}

pub fn run_release_gate_cli(base_dir: &Path, args: &[String]) -> Result<()> {
    let tag = args
        .windows(2)
        .find(|w| w[0] == "--tag")
        .map(|w| w[1].as_str());
    let res = run_release_gate(base_dir, tag);
    println!("{}", serde_json::to_string_pretty(&res)?);
    if !res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        std::process::exit(1);
    }
    Ok(())
}

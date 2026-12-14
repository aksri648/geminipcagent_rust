use crate::security;
use std::path::Path;
use std::process::Command;

fn run_git(base: &Path, repo_path: &str, args: &[&str]) -> (i32, String) {
    let rp = if repo_path.trim().is_empty() {
        "."
    } else {
        repo_path.trim()
    };
    let mut cmd = Command::new("git");
    cmd.args(args).current_dir(rp);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    match cmd.output() {
        Ok(o) => {
            let mut txt = String::from_utf8_lossy(&o.stdout).into_owned();
            let err = String::from_utf8_lossy(&o.stderr);
            if !err.trim().is_empty() {
                if !txt.is_empty() {
                    txt.push('\n');
                }
                txt.push_str(err.trim());
            }
            let code = o.status.code().unwrap_or(-1);
            (code, security::sanitize_output(base, &txt))
        }
        Err(e) => (-1, format!("git spawn error: {e}")),
    }
}

pub fn git_status(base: &Path, repo_path: &str) -> String {
    let (rc, out) = run_git(base, repo_path, &["status", "--short", "--branch"]);
    if rc == 0 {
        out
    } else {
        format!("ERROR (exit={rc}): {out}")
    }
}

pub fn git_diff(base: &Path, repo_path: &str, staged: bool, path: &str) -> String {
    let mut args = vec!["diff"];
    if staged {
        args.push("--cached");
    }
    if !path.trim().is_empty() {
        args.push("--");
        args.push(path.trim());
    }
    let (rc, out) = run_git(base, repo_path, &args);
    if rc != 0 {
        return format!("ERROR (exit={rc}): {out}");
    }
    if out.trim().is_empty() {
        return "(no diff)".to_string();
    }
    if out.chars().count() > 40_000 {
        format!(
            "{}\n... [truncated]",
            out.chars().take(40_000).collect::<String>()
        )
    } else {
        out
    }
}

pub fn git_branch(base: &Path, repo_path: &str, action: &str, name: &str) -> String {
    match action {
        "create" => {
            if name.trim().is_empty() {
                return "ERROR: branch name is required".to_string();
            }
            let (rc, out) = run_git(base, repo_path, &["checkout", "-b", name.trim()]);
            if rc == 0 {
                security::audit_log(base, "git_branch_create", name.trim());
                format!("OK: {out}")
            } else {
                format!("ERROR (exit={rc}): {out}")
            }
        }
        "checkout" => {
            if name.trim().is_empty() {
                return "ERROR: branch name is required".to_string();
            }
            let (rc, out) = run_git(base, repo_path, &["checkout", name.trim()]);
            if rc == 0 {
                security::audit_log(base, "git_branch_checkout", name.trim());
                format!("OK: {out}")
            } else {
                format!("ERROR (exit={rc}): {out}")
            }
        }
        _ => {
            let (rc, out) = run_git(base, repo_path, &["branch", "-a", "-v"]);
            if rc == 0 {
                out
            } else {
                format!("ERROR (exit={rc}): {out}")
            }
        }
    }
}

pub fn git_commit(base: &Path, repo_path: &str, message: &str, add_all: bool) -> String {
    if message.trim().is_empty() {
        return "ERROR: commit message is required".to_string();
    }
    if add_all {
        let (rc, out) = run_git(base, repo_path, &["add", "-A"]);
        if rc != 0 {
            return format!("ERROR (git add exit={rc}): {out}");
        }
    }
    let (rc, out) = run_git(base, repo_path, &["commit", "-m", message.trim()]);
    if rc == 0 {
        security::audit_log(base, "git_commit", &format!("msg={:?}", message.trim()));
        format!("OK:\n{out}")
    } else {
        format!("ERROR (exit={rc}): {out}")
    }
}

use std::io::Write;
use std::process::Stdio;

/// Runs the system curl without placing bearer credentials in the process
/// command line. The Authorization header is fed through curl's stdin config
/// (`-K -`); `-q` is the first argument so user curlrc files are ignored.
pub fn curl_bytes(
    args: &[&str],
    max_secs: u32,
    bearer_token: Option<&str>,
) -> Result<Vec<u8>, String> {
    if let Some(token) = bearer_token.filter(|t| !t.is_empty())
        && token
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\\'))
    {
        return Err("bearer token contains characters unsafe for curl config".into());
    }
    let mut cmd = std::process::Command::new("curl");
    cmd.arg("-q")
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--max-time",
            &max_secs.to_string(),
            "-K",
            "-",
        ])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    if let Some(token) = bearer_token.filter(|t| !t.is_empty()) {
        let config = format!("header = \"Authorization: Bearer {token}\"\n");
        child
            .stdin
            .as_mut()
            .ok_or_else(|| "curl stdin unavailable".to_string())?
            .write_all(config.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(out.stdout)
}

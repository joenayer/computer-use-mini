use anyhow::{anyhow, Result};
use serde_json::Value;
#[cfg(windows)]
use std::time::Duration;

/// Decodes PowerShell stdout as JSON, or returns a diagnostic error containing
/// the operation label, exit code, trimmed stdout, and trimmed stderr.
#[cfg_attr(not(windows), allow(dead_code))]
pub(super) fn decode_ps_json_output(
    stdout_bytes: &[u8],
    stderr_bytes: &[u8],
    exit_code: Option<i32>,
    label: &str,
) -> Result<Value> {
    let stdout = String::from_utf8_lossy(stdout_bytes)
        .trim_start_matches('\u{feff}')
        .trim()
        .to_string();
    let stderr = String::from_utf8_lossy(stderr_bytes)
        .trim_start_matches('\u{feff}')
        .trim()
        .to_string();
    if let Ok(parsed) = serde_json::from_str::<Value>(&stdout) {
        return Ok(parsed);
    }
    Err(anyhow!(
        "{label} failed (exit {exit_code:?}): stdout='{stdout}' stderr='{stderr}'"
    ))
}

/// Runs a PowerShell script headlessly via `-Command -` over stdin on Windows,
/// enforcing `CREATE_NO_WINDOW`, `kill_on_drop(true)`, checked stdin writes,
/// a bounded timeout, and JSON-or-diagnostic decoding.
#[cfg(windows)]
pub(super) async fn run_ps_json(
    script: &str,
    envs: &[(&str, String)],
    timeout: Duration,
    label: &str,
) -> Result<Value> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = tokio::process::Command::new("powershell.exe");
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.kill_on_drop(true);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        "-",
    ]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| anyhow!("{label}: failed to spawn powershell.exe: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .await
            .map_err(|e| anyhow!("{label}: failed to write PowerShell script to stdin: {e}"))?;
        if !script.ends_with('\n') {
            stdin
                .write_all(b"\n")
                .await
                .map_err(|e| anyhow!("{label}: failed to write trailing newline to stdin: {e}"))?;
        }
        stdin
            .shutdown()
            .await
            .map_err(|e| anyhow!("{label}: failed to close PowerShell stdin: {e}"))?;
        drop(stdin);
    }

    let timeout_secs = timeout.as_secs();
    let output = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| anyhow!("{label} timed out after {timeout_secs}s"))??;

    decode_ps_json_output(&output.stdout, &output.stderr, output.status.code(), label)
}

#[cfg(test)]
mod tests {
    use super::decode_ps_json_output;
    use serde_json::json;

    #[test]
    fn decode_ps_json_output_parses_valid_json_with_bom_and_whitespace() {
        let raw = "\u{feff}  {\"ok\":true,\"method\":\"WM_COMMAND\"} \r\n";
        let val = decode_ps_json_output(raw.as_bytes(), b"", Some(0), "win_dialog").unwrap();
        assert_eq!(val, json!({"ok": true, "method": "WM_COMMAND"}));
    }

    #[test]
    fn decode_ps_json_output_returns_diagnostic_error_on_non_json() {
        let err = decode_ps_json_output(
            b"unexpected text",
            b"Add-Type : compilation error",
            Some(1),
            "select_tab",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("select_tab failed (exit Some(1))"));
        assert!(err.contains("stdout='unexpected text'"));
        assert!(err.contains("stderr='Add-Type : compilation error'"));
    }

    #[test]
    fn decode_ps_json_output_handles_empty_stdout_and_none_exit() {
        let err = decode_ps_json_output(b"   ", b"killed", None, "win_dialog")
            .unwrap_err()
            .to_string();
        assert!(err.contains("win_dialog failed (exit None)"));
        assert!(err.contains("stdout=''"));
        assert!(err.contains("stderr='killed'"));
    }
}

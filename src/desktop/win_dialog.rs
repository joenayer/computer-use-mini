use anyhow::Result;
#[cfg(windows)]
use anyhow::anyhow;
#[cfg(not(windows))]
use serde_json::json;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WinDialogRequest {
    pub pid: Option<u64>,
    pub window_id: Option<u64>,
    pub window_title: Option<String>,
    pub button_name: Option<String>,
    pub key: Option<String>,
}

/// Returns `true` when the caller explicitly targets a Win32 `#32770` modal dialog.
pub(super) fn is_explicit_win32_dialog_target(args: &Value) -> bool {
    if args.get("dialog").and_then(|v| v.as_bool()) == Some(true) {
        return true;
    }
    for k in ["window_class", "class", "class_name", "window_title", "title", "window"] {
        if let Some(s) = args.get(k).and_then(|v| v.as_str()) {
            if s.contains("#32770") {
                return true;
            }
        }
    }
    if let Some(tok) = args.get("element_token").and_then(|v| v.as_str()) {
        if tok.contains("#32770") {
            return true;
        }
    }
    false
}

fn normalize_dialog_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "enter" | "return" | "ret" | "vk_return" => Some("return".to_string()),
        "escape" | "esc" | "vk_escape" => Some("escape".to_string()),
        "space" | "spacebar" | "vk_space" => Some("space".to_string()),
        _ => None,
    }
}

/// Extracts a Win32 `#32770` modal dialog request from a `click` or `press_key` action payload.
pub(super) fn extract_win_dialog_request(action: &str, args: &Value) -> Option<WinDialogRequest> {
    let pid = args.get("pid").and_then(|v| v.as_u64());
    let window_id = args
        .get("window_id")
        .or_else(|| args.get("hwnd"))
        .and_then(|v| v.as_u64());
    let window_title = args
        .get("window_title")
        .or_else(|| args.get("title"))
        .or_else(|| args.get("window"))
        .or_else(|| args.get("app"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("#32770"))
        .map(str::to_string);

    match action {
        "click" => {
            let button_name = args
                .get("button")
                .or_else(|| args.get("name"))
                .or_else(|| args.get("label"))
                .or_else(|| args.get("text"))
                .or_else(|| args.get("element_token"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)?;
            Some(WinDialogRequest {
                pid,
                window_id,
                window_title,
                button_name: Some(button_name),
                key: None,
            })
        }
        "press_key" => {
            let raw_key = args.get("key").and_then(|v| v.as_str())?;
            let key = normalize_dialog_key(raw_key)?;
            Some(WinDialogRequest {
                pid,
                window_id,
                window_title,
                button_name: None,
                key: Some(key),
            })
        }
        _ => None,
    }
}

/// Decides whether a failed/timed-out `click` or `press_key` should fall back to the
/// zero-focus-steal Win32 `#32770` modal dialog helper.
pub(super) fn should_try_win_dialog_fallback(
    action: &str,
    args: &Value,
    err_text: &str,
) -> bool {
    if !matches!(action, "click" | "press_key") {
        return false;
    }
    if extract_win_dialog_request(action, args).is_none() {
        return false;
    }
    if is_explicit_win32_dialog_target(args) {
        return true;
    }
    let lower = err_text.to_ascii_lowercase();
    [
        "#32770",
        "modal",
        "dialog",
        "timeout",
        "timed out",
        "uia",
        "element not found",
        "not found",
        "hung",
        "connection refused",
        "connection reset",
        "503",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

#[cfg(any(windows, test))]
pub(super) const WIN_DIALOG_ACT_PS: &str = r##"
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class MiniWinDialog {
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr parent, EnumWindowsProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassName(IntPtr hWnd, StringBuilder sb, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder sb, int max);
    [DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr hWnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    public const uint WM_COMMAND = 0x0111;
    public const uint BM_CLICK   = 0x00F5;
    public const uint WM_KEYDOWN = 0x0100;
    public const uint WM_KEYUP   = 0x0101;
    public const uint VK_RETURN  = 0x0D;
    public const uint VK_ESCAPE  = 0x1B;
    public const uint VK_SPACE   = 0x20;

    public static string ClassName(IntPtr h) {
        var sb = new StringBuilder(256);
        GetClassName(h, sb, sb.Capacity);
        return sb.ToString();
    }

    public static string WindowText(IntPtr h) {
        var sb = new StringBuilder(512);
        GetWindowText(h, sb, sb.Capacity);
        return sb.ToString();
    }

    public static string NormalizeLabel(string s) {
        if (string.IsNullOrEmpty(s)) return "";
        return s.Replace("&", "").Trim();
    }

    public static List<IntPtr> FindDialogs(uint targetPid, IntPtr hintHwnd, string titleSub) {
        var result = new List<IntPtr>();
        if (hintHwnd != IntPtr.Zero && IsWindow(hintHwnd)) {
            if (ClassName(hintHwnd) == "#32770") {
                result.Add(hintHwnd);
                return result;
            }
            if (targetPid == 0) {
                uint p;
                GetWindowThreadProcessId(hintHwnd, out p);
                targetPid = p;
            }
        }
        string sub = (titleSub ?? "").Trim();
        EnumWindows((h, _) => {
            if (!IsWindowVisible(h)) return true;
            if (ClassName(h) != "#32770") return true;
            uint pid;
            GetWindowThreadProcessId(h, out pid);
            if (targetPid != 0 && pid != targetPid) return true;
            if (!string.IsNullOrEmpty(sub)) {
                string t = WindowText(h);
                if (t.IndexOf(sub, StringComparison.OrdinalIgnoreCase) < 0) return true;
            }
            result.Add(h);
            return true;
        }, IntPtr.Zero);
        return result;
    }

    public static List<IntPtr> FindButtons(IntPtr dlgHwnd) {
        var buttons = new List<IntPtr>();
        EnumChildWindows(dlgHwnd, (h, _) => {
            if (ClassName(h).Equals("Button", StringComparison.OrdinalIgnoreCase)) {
                buttons.Add(h);
            }
            return true;
        }, IntPtr.Zero);
        return buttons;
    }
}
'@

function Emit-Json($obj) {
    $obj | ConvertTo-Json -Compress -Depth 6
    exit 0
}

$fgBefore = [MiniWinDialog]::GetForegroundWindow().ToInt64()
$envPid = if ($env:MINI_DLG_PID) { [uint32]$env:MINI_DLG_PID } else { [uint32]0 }
$envHwnd = if ($env:MINI_DLG_HWND) { New-Object IntPtr([int64]$env:MINI_DLG_HWND) } else { [IntPtr]::Zero }
$envTitle = if ($env:MINI_DLG_TITLE) { $env:MINI_DLG_TITLE } else { "" }
$envButton = if ($env:MINI_DLG_BUTTON) { $env:MINI_DLG_BUTTON.Trim() } else { "" }
$envKey = if ($env:MINI_DLG_KEY) { $env:MINI_DLG_KEY.Trim().ToLowerInvariant() } else { "" }

$dialogs = [MiniWinDialog]::FindDialogs($envPid, $envHwnd, $envTitle)
if ($dialogs.Count -eq 0 -and -not [string]::IsNullOrEmpty($envTitle)) {
    # Retry matching by PID alone in case title was the parent window's title
    $dialogs = [MiniWinDialog]::FindDialogs($envPid, $envHwnd, "")
}

if ($dialogs.Count -eq 0) {
    Emit-Json @{
        ok = $false
        error = "no visible #32770 modal dialog found"
        focus_stolen = ([MiniWinDialog]::GetForegroundWindow().ToInt64() -ne $fgBefore)
    }
}

$dlg = $dialogs[0]
$dlgTitle = [MiniWinDialog]::WindowText($dlg)
$buttons = [MiniWinDialog]::FindButtons($dlg)

$stdIds = @{
    "ok" = 1
    "cancel" = 2
    "abort" = 3
    "retry" = 4
    "ignore" = 5
    "yes" = 6
    "no" = 7
}

if (-not [string]::IsNullOrEmpty($envButton)) {
    $want = [MiniWinDialog]::NormalizeLabel($envButton)
    $matchedBtn = [IntPtr]::Zero
    $matchedText = ""
    $seenButtons = New-Object System.Collections.Generic.List[string]

    foreach ($b in $buttons) {
        $lbl = [MiniWinDialog]::NormalizeLabel([MiniWinDialog]::WindowText($b))
        $seenButtons.Add($lbl)
        if ($matchedBtn -eq [IntPtr]::Zero -and $lbl.Equals($want, [StringComparison]::OrdinalIgnoreCase)) {
            $matchedBtn = $b
            $matchedText = $lbl
        }
    }
    if ($matchedBtn -eq [IntPtr]::Zero) {
        foreach ($b in $buttons) {
            $lbl = [MiniWinDialog]::NormalizeLabel([MiniWinDialog]::WindowText($b))
            if ($lbl.IndexOf($want, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $matchedBtn = $b
                $matchedText = $lbl
                break
            }
        }
    }
    if ($matchedBtn -eq [IntPtr]::Zero -and $stdIds.ContainsKey($want.ToLowerInvariant())) {
        $wantId = $stdIds[$want.ToLowerInvariant()]
        foreach ($b in $buttons) {
            if ([MiniWinDialog]::GetDlgCtrlID($b) -eq $wantId) {
                $matchedBtn = $b
                $matchedText = [MiniWinDialog]::NormalizeLabel([MiniWinDialog]::WindowText($b))
                break
            }
        }
    }

    if ($matchedBtn -eq [IntPtr]::Zero) {
        Emit-Json @{
            ok = $false
            error = "button '$envButton' not found in #32770 dialog '$dlgTitle'"
            dialog_hwnd = $dlg.ToInt64()
            available_buttons = @($seenButtons)
            focus_stolen = ([MiniWinDialog]::GetForegroundWindow().ToInt64() -ne $fgBefore)
        }
    }

    $ctrlId = [MiniWinDialog]::GetDlgCtrlID($matchedBtn)
    $method = "WM_COMMAND"
    if ($ctrlId -gt 0) {
        $null = [MiniWinDialog]::PostMessage($dlg, [MiniWinDialog]::WM_COMMAND, (New-Object IntPtr($ctrlId)), $matchedBtn)
    } else {
        $method = "BM_CLICK"
        $null = [MiniWinDialog]::PostMessage($matchedBtn, [MiniWinDialog]::BM_CLICK, [IntPtr]::Zero, [IntPtr]::Zero)
    }
    Start-Sleep -Milliseconds 80
    $closed = -not [MiniWinDialog]::IsWindow($dlg)
    $fgAfter = [MiniWinDialog]::GetForegroundWindow().ToInt64()
    Emit-Json @{
        ok = $true
        method = $method
        dialog_class = "#32770"
        dialog_hwnd = $dlg.ToInt64()
        dialog_title = $dlgTitle
        button_hwnd = $matchedBtn.ToInt64()
        button_text = $matchedText
        control_id = $ctrlId
        dialog_closed = $closed
        focus_stolen = ($fgAfter -ne $fgBefore)
    }
}

if (-not [string]::IsNullOrEmpty($envKey)) {
    $vk = switch ($envKey) {
        "return" { [MiniWinDialog]::VK_RETURN }
        "enter"  { [MiniWinDialog]::VK_RETURN }
        "escape" { [MiniWinDialog]::VK_ESCAPE }
        "esc"    { [MiniWinDialog]::VK_ESCAPE }
        "space"  { [MiniWinDialog]::VK_SPACE }
        default  { [uint32]0 }
    }
    if ($vk -eq 0) {
        Emit-Json @{
            ok = $false
            error = "unsupported dialog key '$envKey'"
            dialog_hwnd = $dlg.ToInt64()
            focus_stolen = ([MiniWinDialog]::GetForegroundWindow().ToInt64() -ne $fgBefore)
        }
    }
    $null = [MiniWinDialog]::PostMessage($dlg, [MiniWinDialog]::WM_KEYDOWN, (New-Object IntPtr([int]$vk)), [IntPtr]::Zero)
    $null = [MiniWinDialog]::PostMessage($dlg, [MiniWinDialog]::WM_KEYUP, (New-Object IntPtr([int]$vk)), [IntPtr]::Zero)
    Start-Sleep -Milliseconds 80
    $closed = -not [MiniWinDialog]::IsWindow($dlg)
    $method = "PostMessage_WM_KEYDOWN"
    if (-not $closed -and ($vk -eq [MiniWinDialog]::VK_RETURN -or $vk -eq [MiniWinDialog]::VK_ESCAPE)) {
        $preferredIds = if ($vk -eq [MiniWinDialog]::VK_RETURN) { @(1, 6) } else { @(2, 7) }
        foreach ($cid in $preferredIds) {
            foreach ($b in $buttons) {
                if ([MiniWinDialog]::GetDlgCtrlID($b) -eq $cid) {
                    $null = [MiniWinDialog]::PostMessage($dlg, [MiniWinDialog]::WM_COMMAND, (New-Object IntPtr($cid)), $b)
                    Start-Sleep -Milliseconds 80
                    $closed = -not [MiniWinDialog]::IsWindow($dlg)
                    $method = "WM_COMMAND_fallback"
                    break
                }
            }
            if ($closed) { break }
        }
    }
    $fgAfter = [MiniWinDialog]::GetForegroundWindow().ToInt64()
    Emit-Json @{
        ok = $true
        method = $method
        dialog_class = "#32770"
        dialog_hwnd = $dlg.ToInt64()
        dialog_title = $dlgTitle
        key = $envKey
        dialog_closed = $closed
        focus_stolen = ($fgAfter -ne $fgBefore)
    }
}

Emit-Json @{
    ok = $false
    error = "neither button nor key specified for #32770 dialog helper"
    dialog_hwnd = $dlg.ToInt64()
    focus_stolen = ([MiniWinDialog]::GetForegroundWindow().ToInt64() -ne $fgBefore)
}
"##;

#[cfg(windows)]
pub(super) async fn act_win_dialog_windows(req: &WinDialogRequest) -> Result<Value> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = tokio::process::Command::new("powershell.exe");
    cmd.creation_flags(CREATE_NO_WINDOW);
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
    if let Some(pid) = req.pid {
        cmd.env("MINI_DLG_PID", pid.to_string());
    }
    if let Some(hwnd) = req.window_id {
        cmd.env("MINI_DLG_HWND", hwnd.to_string());
    }
    if let Some(ref title) = req.window_title {
        cmd.env("MINI_DLG_TITLE", title);
    }
    if let Some(ref btn) = req.button_name {
        cmd.env("MINI_DLG_BUTTON", btn);
    }
    if let Some(ref key) = req.key {
        cmd.env("MINI_DLG_KEY", key);
    }

    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(WIN_DIALOG_ACT_PS.as_bytes()).await;
        let _ = stdin.write_all(b"\n").await;
        let _ = stdin.shutdown().await;
    }

    let output = tokio::time::timeout(std::time::Duration::from_secs(10), child.wait_with_output())
        .await
        .map_err(|_| anyhow!("win32 #32770 dialog helper timed out after 10s"))??;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if let Ok(parsed) = serde_json::from_str::<Value>(&stdout) {
        return Ok(parsed);
    }
    Err(anyhow!(
        "win32 #32770 dialog helper failed (exit {:?}): stdout='{}' stderr='{}'",
        output.status.code(),
        stdout,
        stderr
    ))
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub(super) async fn act_win_dialog_windows(_req: &WinDialogRequest) -> Result<Value> {
    Ok(json!({
        "ok": false,
        "error": "Win32 #32770 modal dialog helper is Windows-only"
    }))
}

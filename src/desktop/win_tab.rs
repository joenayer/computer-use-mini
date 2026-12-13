use anyhow::{anyhow, Result};
#[cfg(not(windows))]
use serde_json::json;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SelectTabRequest {
    pub pid: Option<u64>,
    pub window_id: Option<u64>,
    pub window_title: Option<String>,
    pub tab_name: Option<String>,
    pub tab_index: Option<usize>,
}

pub(super) fn parse_select_tab_request(args: &Value) -> Result<SelectTabRequest> {
    let pid = args.get("pid").and_then(|v| v.as_u64());
    let window_id = args
        .get("window_id")
        .or_else(|| args.get("hwnd"))
        .and_then(|v| v.as_u64());
    let window_title = args
        .get("window_title")
        .or_else(|| args.get("app"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let tab_name = args
        .get("tab")
        .or_else(|| args.get("name"))
        .or_else(|| args.get("title"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let tab_index = args
        .get("index")
        .or_else(|| args.get("tab_index"))
        .and_then(|v| v.as_u64())
        .map(|u| u as usize);

    if tab_name.is_none() && tab_index.is_none() {
        return Err(anyhow!(
            "select_tab requires 'tab' (or 'name'/'title') or 0-based 'index'"
        ));
    }
    if pid.is_none() && window_id.is_none() && window_title.is_none() {
        return Err(anyhow!(
            "select_tab requires a target window: provide 'pid', 'window_id', or 'window_title'"
        ));
    }

    Ok(SelectTabRequest {
        pid,
        window_id,
        window_title,
        tab_name,
        tab_index,
    })
}

/// Encode a PowerShell script as UTF-16LE base64 for `-EncodedCommand`.
#[cfg(any(windows, test))]
pub(super) fn encode_ps_utf16le(script: &str) -> String {
    use base64::Engine;
    let utf16: Vec<u8> = script
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    base64::engine::general_purpose::STANDARD.encode(utf16)
}

#[cfg(any(windows, test))]
pub(super) const WIN_SELECT_TAB_PS: &str = r#"
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class MiniWinTab {
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr parent, EnumWindowsProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassName(IntPtr hWnd, StringBuilder sb, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder sb, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool IsWow64Process(IntPtr hProcess, out bool wow64);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr VirtualAllocEx(IntPtr hProcess, IntPtr addr, UIntPtr size, uint allocType, uint protect);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool VirtualFreeEx(IntPtr hProcess, IntPtr addr, UIntPtr size, uint freeType);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr baseAddr, byte[] buf, UIntPtr size, out UIntPtr written);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr baseAddr, byte[] buf, UIntPtr size, out UIntPtr read);

    public const uint TCM_GETITEMCOUNT = 0x1304;
    public const uint TCM_GETCURSEL    = 0x130B;
    public const uint TCM_SETCURSEL    = 0x130C;
    public const uint TCM_SETCURFOCUS  = 0x1330;
    public const uint TCM_GETITEMW     = 0x133C;
    public const uint TCIF_TEXT        = 0x0001;

    private const uint PROCESS_VM_OPERATION = 0x0008;
    private const uint PROCESS_VM_READ      = 0x0010;
    private const uint PROCESS_VM_WRITE     = 0x0020;
    private const uint PROCESS_QUERY_LIMITED = 0x1000;
    private const uint MEM_COMMIT_RESERVE   = 0x3000;
    private const uint MEM_RELEASE          = 0x8000;
    private const uint PAGE_READWRITE       = 0x04;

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

    public static List<string> ReadSysTabLabels(IntPtr tabHwnd, int count) {
        var labels = new List<string>();
        uint pid;
        GetWindowThreadProcessId(tabHwnd, out pid);
        if (pid == 0 || count <= 0) return labels;

        IntPtr hProc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_LIMITED, false, pid);
        if (hProc == IntPtr.Zero) return labels;
        try {
            bool isWow64 = false;
            if (IntPtr.Size == 8) { IsWow64Process(hProc, out isWow64); }
            bool target32 = (IntPtr.Size == 4) || isWow64;
            int structSize = target32 ? 28 : 40;
            const int maxChars = 256;
            int textBytes = maxChars * 2;
            int totalBytes = 64 + textBytes;

            IntPtr remoteMem = VirtualAllocEx(hProc, IntPtr.Zero, (UIntPtr)totalBytes, MEM_COMMIT_RESERVE, PAGE_READWRITE);
            if (remoteMem == IntPtr.Zero) return labels;
            try {
                IntPtr remoteText = new IntPtr(remoteMem.ToInt64() + 64);
                byte[] tcItem = new byte[structSize];
                byte[] textBuf = new byte[textBytes];
                for (int i = 0; i < count; i++) {
                    Array.Clear(tcItem, 0, tcItem.Length);
                    Array.Clear(textBuf, 0, textBuf.Length);
                    BitConverter.GetBytes(TCIF_TEXT).CopyTo(tcItem, 0);
                    if (target32) {
                        BitConverter.GetBytes((uint)remoteText.ToInt64()).CopyTo(tcItem, 12);
                        BitConverter.GetBytes(maxChars).CopyTo(tcItem, 16);
                    } else {
                        BitConverter.GetBytes(remoteText.ToInt64()).CopyTo(tcItem, 16);
                        BitConverter.GetBytes(maxChars).CopyTo(tcItem, 24);
                    }
                    UIntPtr written, read;
                    if (!WriteProcessMemory(hProc, remoteMem, tcItem, (UIntPtr)tcItem.Length, out written)) {
                        labels.Add("");
                        continue;
                    }
                    IntPtr ok = SendMessage(tabHwnd, TCM_GETITEMW, new IntPtr(i), remoteMem);
                    if (ok != IntPtr.Zero && ReadProcessMemory(hProc, remoteText, textBuf, (UIntPtr)textBuf.Length, out read)) {
                        string s = Encoding.Unicode.GetString(textBuf);
                        int nul = s.IndexOf('\0');
                        if (nul >= 0) s = s.Substring(0, nul);
                        labels.Add(s);
                    } else {
                        labels.Add("");
                    }
                }
            } finally {
                VirtualFreeEx(hProc, remoteMem, UIntPtr.Zero, MEM_RELEASE);
            }
        } finally {
            CloseHandle(hProc);
        }
        return labels;
    }

    public static List<IntPtr> FindTopWindows(uint targetPid, string titleSub) {
        var result = new List<IntPtr>();
        string sub = (titleSub ?? "").Trim();
        EnumWindows((h, _) => {
            if (!IsWindowVisible(h)) return true;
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

    public static List<IntPtr> FindTabControls(IntPtr parent) {
        var result = new List<IntPtr>();
        EnumChildWindows(parent, (h, _) => {
            string cls = ClassName(h);
            if (cls.IndexOf("SysTabControl32", StringComparison.OrdinalIgnoreCase) >= 0) {
                result.Add(h);
            }
            return true;
        }, IntPtr.Zero);
        return result;
    }
}
'@

function Emit-Json($obj) {
    $obj | ConvertTo-Json -Compress -Depth 6
    exit 0
}

$fgBefore = [MiniWinTab]::GetForegroundWindow().ToInt64()
$envPid = if ($env:MINI_TAB_PID) { [uint32]$env:MINI_TAB_PID } else { [uint32]0 }
$envHwnd = if ($env:MINI_TAB_HWND) { [int64]$env:MINI_TAB_HWND } else { [int64]0 }
$envWinTitle = if ($env:MINI_TAB_WINDOW_TITLE) { $env:MINI_TAB_WINDOW_TITLE } else { "" }
$envTabName = if ($env:MINI_TAB_NAME) { $env:MINI_TAB_NAME } else { "" }
$hasTabIndex = -not [string]::IsNullOrEmpty($env:MINI_TAB_INDEX)
$envTabIndex = if ($hasTabIndex) { [int]$env:MINI_TAB_INDEX } else { -1 }

$topWindows = New-Object System.Collections.Generic.List[IntPtr]
if ($envHwnd -ne 0) {
    $h = New-Object IntPtr($envHwnd)
    if ([MiniWinTab]::IsWindow($h)) { $topWindows.Add($h) }
}
if ($topWindows.Count -eq 0) {
    foreach ($w in [MiniWinTab]::FindTopWindows($envPid, $envWinTitle)) {
        $topWindows.Add($w)
    }
}

if ($topWindows.Count -eq 0) {
    Emit-Json @{
        ok = $false
        switched = $false
        error = "target window not found"
        focus_stolen = ([MiniWinTab]::GetForegroundWindow().ToInt64() -ne $fgBefore)
    }
}

$allTabsSeen = New-Object System.Collections.Generic.List[string]
$tabItemCond = New-Object System.Windows.Automation.PropertyCondition(
    [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
    [System.Windows.Automation.ControlType]::TabItem
)

# Pass 1: Win32 SysTabControl32 (WinForms / native Win32) via TCM_GETITEMW + TCM_SETCURFOCUS (0x1330)
foreach ($win in $topWindows) {
    $tabCtrls = [MiniWinTab]::FindTabControls($win)
    foreach ($tabHwnd in $tabCtrls) {
        $count = [MiniWinTab]::SendMessage($tabHwnd, [MiniWinTab]::TCM_GETITEMCOUNT, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32()
        if ($count -le 0) { continue }

        $labels = [MiniWinTab]::ReadSysTabLabels($tabHwnd, $count)
        foreach ($lbl in $labels) { $allTabsSeen.Add($lbl) }

        $matchedIdx = -1
        if ($hasTabIndex) {
            if ($envTabIndex -ge 0 -and $envTabIndex -lt $count) {
                $matchedIdx = $envTabIndex
            }
        } else {
            # Exact case-insensitive match first
            for ($i = 0; $i -lt $labels.Count; $i++) {
                if ($labels[$i].Equals($envTabName, [StringComparison]::OrdinalIgnoreCase)) {
                    $matchedIdx = $i
                    break
                }
            }
            # Substring case-insensitive match second
            if ($matchedIdx -lt 0) {
                for ($i = 0; $i -lt $labels.Count; $i++) {
                    if ($labels[$i].IndexOf($envTabName, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                        $matchedIdx = $i
                        break
                    }
                }
            }
        }

        if ($matchedIdx -ge 0) {
            $prevIdx = [MiniWinTab]::SendMessage($tabHwnd, [MiniWinTab]::TCM_GETCURSEL, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32()
            $null = [MiniWinTab]::SendMessage($tabHwnd, [MiniWinTab]::TCM_SETCURFOCUS, (New-Object IntPtr($matchedIdx)), [IntPtr]::Zero)
            $afterIdx = [MiniWinTab]::SendMessage($tabHwnd, [MiniWinTab]::TCM_GETCURSEL, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32()
            if ($afterIdx -ne $matchedIdx) {
                $null = [MiniWinTab]::SendMessage($tabHwnd, [MiniWinTab]::TCM_SETCURSEL, (New-Object IntPtr($matchedIdx)), [IntPtr]::Zero)
                $null = [MiniWinTab]::SendMessage($tabHwnd, [MiniWinTab]::TCM_SETCURFOCUS, (New-Object IntPtr($matchedIdx)), [IntPtr]::Zero)
                $afterIdx = [MiniWinTab]::SendMessage($tabHwnd, [MiniWinTab]::TCM_GETCURSEL, [IntPtr]::Zero, [IntPtr]::Zero).ToInt32()
            }
            $fgAfter = [MiniWinTab]::GetForegroundWindow().ToInt64()
            $matchedName = if ($matchedIdx -lt $labels.Count) { $labels[$matchedIdx] } else { "" }
            Emit-Json @{
                ok = ($afterIdx -eq $matchedIdx)
                switched = ($afterIdx -eq $matchedIdx)
                already_selected = ($prevIdx -eq $matchedIdx)
                method = "TCM_SETCURFOCUS"
                window_hwnd = $win.ToInt64()
                tab_hwnd = $tabHwnd.ToInt64()
                tab_index = $afterIdx
                previous_index = $prevIdx
                tab_name = $matchedName
                available_tabs = @($labels)
                focus_stolen = ($fgAfter -ne $fgBefore)
            }
        }
    }
}

# Pass 2: Fallback for WPF / WinUI / XAML / Electron tabs via UIA SelectionItemPattern
foreach ($win in $topWindows) {
    try {
        $root = [System.Windows.Automation.AutomationElement]::FromHandle($win)
        $items = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, $tabItemCond)
        if ($items.Count -eq 0) { continue }
        $labels = New-Object System.Collections.Generic.List[string]
        for ($i = 0; $i -lt $items.Count; $i++) {
            $n = $items[$i].Current.Name
            $labels.Add($n)
            $allTabsSeen.Add($n)
        }
        $matchedIdx = -1
        if ($hasTabIndex) {
            if ($envTabIndex -ge 0 -and $envTabIndex -lt $items.Count) { $matchedIdx = $envTabIndex }
        } else {
            for ($i = 0; $i -lt $labels.Count; $i++) {
                if ($labels[$i].Equals($envTabName, [StringComparison]::OrdinalIgnoreCase)) { $matchedIdx = $i; break }
            }
            if ($matchedIdx -lt 0) {
                for ($i = 0; $i -lt $labels.Count; $i++) {
                    if ($labels[$i].IndexOf($envTabName, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $matchedIdx = $i; break }
                }
            }
        }
        if ($matchedIdx -ge 0) {
            $item = $items[$matchedIdx]
            $patObj = $null
            if ($item.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$patObj)) {
                $selPat = [System.Windows.Automation.SelectionItemPattern]$patObj
                $selPat.Select()
                $fgAfter = [MiniWinTab]::GetForegroundWindow().ToInt64()
                Emit-Json @{
                    ok = $true
                    switched = $true
                    method = "UIA_SelectionItemPattern"
                    window_hwnd = $win.ToInt64()
                    tab_index = $matchedIdx
                    tab_name = $labels[$matchedIdx]
                    available_tabs = @($labels)
                    focus_stolen = ($fgAfter -ne $fgBefore)
                }
            }
        }
    } catch {}
}

Emit-Json @{
    ok = $false
    switched = $false
    error = "matching tab not found"
    available_tabs = @($allTabsSeen)
    focus_stolen = ([MiniWinTab]::GetForegroundWindow().ToInt64() -ne $fgBefore)
}
"#;

#[cfg(windows)]
pub(super) async fn select_tab_windows(req: &SelectTabRequest) -> Result<Value> {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let encoded = encode_ps_utf16le(WIN_SELECT_TAB_PS);
    let mut cmd = tokio::process::Command::new("powershell.exe");
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-EncodedCommand",
        &encoded,
    ]);
    if let Some(pid) = req.pid {
        cmd.env("MINI_TAB_PID", pid.to_string());
    }
    if let Some(hwnd) = req.window_id {
        cmd.env("MINI_TAB_HWND", hwnd.to_string());
    }
    if let Some(ref title) = req.window_title {
        cmd.env("MINI_TAB_WINDOW_TITLE", title);
    }
    if let Some(ref tab) = req.tab_name {
        cmd.env("MINI_TAB_NAME", tab);
    }
    if let Some(idx) = req.tab_index {
        cmd.env("MINI_TAB_INDEX", idx.to_string());
    }

    let output = tokio::time::timeout(std::time::Duration::from_secs(15), cmd.output())
        .await
        .map_err(|_| anyhow!("select_tab timed out after 15s"))??;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if let Ok(parsed) = serde_json::from_str::<Value>(&stdout) {
        return Ok(parsed);
    }
    Err(anyhow!(
        "select_tab failed (exit {:?}): stdout='{}' stderr='{}'",
        output.status.code(),
        stdout,
        stderr
    ))
}

#[cfg(not(windows))]
pub(super) async fn select_tab_windows(_req: &SelectTabRequest) -> Result<Value> {
    Ok(json!({
        "ok": false,
        "switched": false,
        "error": "native Win32 TCM_SETCURFOCUS select_tab is Windows-only; on Linux/macOS pass element_token (or x/y) with action='click' or action='select_tab' to click the tab in the background"
    }))
}

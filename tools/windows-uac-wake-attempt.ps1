# SPDX-License-Identifier: GPL-2.0-or-later
# Disposable UAC lab only (wake experiment). windows-uac-wake-experiment.ps1 starts this script through PsExec as
# SYSTEM in the interactive session, the identity and session of the product's watch helper. It tries one way of
# waking the parked consent prompt and writes one line about the calls it made. It never synthesizes input.
param(
    [Parameter(Mandatory)][ValidateSet('restore', 'syscommand', 'foreground', 'attach', 'switch')][string]$Method,
    [Parameter(Mandatory)][string]$Out
)
$ErrorActionPreference = 'Stop'
try {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class UacLabWake {
    delegate bool EnumProc(IntPtr window, IntPtr parameter);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc callback, IntPtr parameter);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder name, int length);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll", SetLastError = true)] public static extern bool ShowWindow(IntPtr window, int command);
    [DllImport("user32.dll", SetLastError = true)] public static extern bool SetForegroundWindow(IntPtr window);
    [DllImport("user32.dll", SetLastError = true)] public static extern bool BringWindowToTop(IntPtr window);
    [DllImport("user32.dll", SetLastError = true)] public static extern bool AttachThreadInput(uint attach, uint attachTo, bool join);
    [DllImport("user32.dll")] public static extern void SwitchToThisWindow(IntPtr window, bool altTab);
    [DllImport("user32.dll", SetLastError = true)] public static extern bool PostMessage(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr window);
    [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
    public static List<IntPtr> Parked() {
        var found = new List<IntPtr>();
        EnumWindows((window, parameter) => {
            var name = new StringBuilder(256);
            GetClassName(window, name, name.Capacity);
            if (name.ToString() == "$$$Secure UAP Dummy Window Class For Interim Dialog") found.Add(window);
            return true;
        }, IntPtr.Zero);
        return found;
    }
    public static string Owner(IntPtr window) {
        if (window == IntPtr.Zero) return "none";
        uint pid;
        GetWindowThreadProcessId(window, out pid);
        string name;
        try { name = System.Diagnostics.Process.GetProcessById((int)pid).ProcessName; } catch { name = "?"; }
        return name + ":" + pid;
    }
}
'@
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $session = (Get-Process -Id $PID).SessionId
    $windows = [UacLabWake]::Parked()
    if ($windows.Count -eq 0) {
        "method=$Method identity=$identity session=$session result=no_parked_window" | Set-Content -LiteralPath $Out -Encoding utf8
        exit 0
    }
    $window = $windows[0]
    $calls = New-Object System.Collections.Generic.List[string]
    function Add-Call([string]$name, [bool]$ok) {
        $calls.Add(('{0}={1}/err{2}' -f $name, $ok.ToString().ToLowerInvariant(), [Runtime.InteropServices.Marshal]::GetLastWin32Error()))
    }
    $foregroundBefore = [UacLabWake]::Owner([UacLabWake]::GetForegroundWindow())
    $iconicBefore = [UacLabWake]::IsIconic($window)
    switch ($Method) {
        'restore' { Add-Call 'ShowWindow(SW_RESTORE)' ([UacLabWake]::ShowWindow($window, 9)) }
        'syscommand' { Add-Call 'PostMessage(WM_SYSCOMMAND,SC_RESTORE)' ([UacLabWake]::PostMessage($window, 0x0112, [IntPtr]0xF120, [IntPtr]::Zero)) }
        'foreground' { Add-Call 'SetForegroundWindow' ([UacLabWake]::SetForegroundWindow($window)) }
        'attach' {
            $foreground = [UacLabWake]::GetForegroundWindow()
            $ignored = [uint32]0
            $foregroundThread = [UacLabWake]::GetWindowThreadProcessId($foreground, [ref]$ignored)
            $ownThread = [UacLabWake]::GetCurrentThreadId()
            $attached = $false
            if ($foregroundThread -ne 0 -and $foregroundThread -ne $ownThread) {
                $attached = [UacLabWake]::AttachThreadInput($ownThread, $foregroundThread, $true)
                Add-Call 'AttachThreadInput' $attached
            }
            Add-Call 'ShowWindow(SW_RESTORE)' ([UacLabWake]::ShowWindow($window, 9))
            Add-Call 'BringWindowToTop' ([UacLabWake]::BringWindowToTop($window))
            Add-Call 'SetForegroundWindow' ([UacLabWake]::SetForegroundWindow($window))
            if ($attached) { [void][UacLabWake]::AttachThreadInput($ownThread, $foregroundThread, $false) }
        }
        'switch' { [UacLabWake]::SwitchToThisWindow($window, $true); $calls.Add('SwitchToThisWindow=void') }
    }
    Start-Sleep -Milliseconds 500
    $line = 'method={0} identity={1} session={2} window=0x{3:x} owner={4} iconic_before={5} foreground_before={6} calls=[{7}] foreground_after={8} parked_after={9}' -f `
        $Method, $identity, $session, $window.ToInt64(), [UacLabWake]::Owner($window), $iconicBefore, $foregroundBefore, ($calls -join '; '), `
        [UacLabWake]::Owner([UacLabWake]::GetForegroundWindow()), [UacLabWake]::Parked().Count
    $line | Set-Content -LiteralPath $Out -Encoding utf8
} catch {
    "method=$Method result=error $($_.Exception.Message)" | Set-Content -LiteralPath $Out -Encoding utf8
}
exit 0

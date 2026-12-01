# SPDX-License-Identifier: GPL-2.0-or-later
# Disposable UAC lab only. Ends every consent.exe the way the service ends an
# expired parked prompt (ADR 0055): TerminateProcess with ERROR_CANCELLED (1223),
# then a bounded wait for the exit. Prints one line per process, or 'none'.
param([int]$WaitMilliseconds = 5000)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class UacLabConsentCancel {
    const uint ProcessTerminate = 0x0001;
    const uint ProcessQueryLimitedInformation = 0x1000;
    const uint Synchronize = 0x00100000;
    const uint ErrorCancelled = 1223;
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool TerminateProcess(IntPtr process, uint exitCode);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);
    public static string Cancel(uint pid, uint waitMilliseconds) {
        IntPtr process = OpenProcess(ProcessTerminate | ProcessQueryLimitedInformation | Synchronize, false, pid);
        if (process == IntPtr.Zero) return "open_failed:" + Marshal.GetLastWin32Error();
        try {
            if (!TerminateProcess(process, ErrorCancelled)) return "terminate_failed:" + Marshal.GetLastWin32Error();
            if (WaitForSingleObject(process, waitMilliseconds) != 0) return "still_running";
            uint exitCode;
            if (!GetExitCodeProcess(process, out exitCode)) return "exit_code_unavailable:" + Marshal.GetLastWin32Error();
            return "exited:" + exitCode;
        } finally {
            CloseHandle(process);
        }
    }
}
'@
# consent.exe runs as SYSTEM; the runner's administrator opens it through SeDebugPrivilege.
[System.Diagnostics.Process]::EnterDebugMode()
$lines = @(Get-Process -Name consent -ErrorAction SilentlyContinue | ForEach-Object {
    'pid={0} {1}' -f $_.Id, [UacLabConsentCancel]::Cancel([uint32]$_.Id, [uint32]$WaitMilliseconds)
})
if ($lines.Count -eq 0) { 'none' } else { $lines }

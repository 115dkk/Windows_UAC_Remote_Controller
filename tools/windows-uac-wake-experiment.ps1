# SPDX-License-Identifier: GPL-2.0-or-later
# Disposable UAC lab only (wake experiment, run on workflow_dispatch). ADR 0051 says only a real click wakes a
# consent prompt parked on the taskbar, but every attempt behind that claim ran from a non-elevated windowless shell.
# This script puts a window of another process in front, lets the lab's standard user ask for elevation from a hidden
# process so the prompt parks, and tries one way of waking it per fresh prompt: none (control), the runner's
# administrator, and SYSTEM in the interactive session (the watch helper's identity) through PsExec. A way works when
# the input desktop leaves Default and the service journals the request as observed. The last round leaves a parked
# prompt alone to see the service end it after the deadline (ADR 0055).
# Run 47226945790 never parked a prompt: nobody had touched the runner for longer than the foreground lock timeout, so
# any process could take the foreground and Windows showed every prompt at once. A person using a PC keeps that lock
# held. So this script lengthens the timeout and presses F15, a key nothing uses, into its own foreground window
# before every request. No input ever reaches consent.exe or the taskbar.
param(
    [Parameter(Mandatory)][string]$JournalPath,
    [Parameter(Mandatory)][string]$RequestScript,
    [Parameter(Mandatory)][pscredential]$Credential,
    [Parameter(Mandatory)][string]$WorkDir,
    [Parameter(Mandatory)][string]$Evidence
)
$ErrorActionPreference = 'Continue'
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class UacLabPark {
    delegate bool EnumProc(IntPtr window, IntPtr parameter);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc callback, IntPtr parameter);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder name, int length);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll", SetLastError = true)] public static extern bool SetForegroundWindow(IntPtr window);
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool GetUserObjectInformation(IntPtr handle, int index, StringBuilder info, int length, out int needed);
    [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr handle);
    [DllImport("user32.dll", SetLastError = true)] static extern bool SystemParametersInfo(uint action, uint param, ref uint value, uint winIni);
    [DllImport("user32.dll", SetLastError = true)] static extern bool SystemParametersInfo(uint action, uint param, IntPtr value, uint winIni);
    [StructLayout(LayoutKind.Sequential)] struct LastInputInfo { public uint Size; public uint Time; }
    [DllImport("user32.dll")] static extern bool GetLastInputInfo(ref LastInputInfo info);
    [DllImport("user32.dll")] static extern void keybd_event(byte key, byte scan, uint flags, UIntPtr extra);
    public static uint ForegroundLockTimeout() {
        uint value = 0;
        return SystemParametersInfo(0x2000, 0, ref value, 0) ? value : uint.MaxValue;
    }
    public static string SetForegroundLockTimeout(uint milliseconds) {
        return SystemParametersInfo(0x2001, 0, (IntPtr)milliseconds, 0) ? "ok" : "failed:" + Marshal.GetLastWin32Error();
    }
    public static uint IdleMilliseconds() {
        var info = new LastInputInfo { Size = (uint)Marshal.SizeOf(typeof(LastInputInfo)) };
        if (!GetLastInputInfo(ref info)) return uint.MaxValue;
        return unchecked((uint)Environment.TickCount - info.Time);
    }
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindow(string className, string title);
    public static bool HasTaskbar() { return FindWindow("Shell_TrayWnd", null) != IntPtr.Zero; }
    public static void PressUnusedKey() {
        keybd_event(0x7E, 0, 0, UIntPtr.Zero);
        keybd_event(0x7E, 0, 2, UIntPtr.Zero);
    }
    public static int Parked() {
        int count = 0;
        EnumWindows((window, parameter) => {
            var name = new StringBuilder(256);
            GetClassName(window, name, name.Capacity);
            if (name.ToString() == "$$$Secure UAP Dummy Window Class For Interim Dialog") count++;
            return true;
        }, IntPtr.Zero);
        return count;
    }
    public static string Owner(IntPtr window) {
        if (window == IntPtr.Zero) return "none";
        uint pid;
        GetWindowThreadProcessId(window, out pid);
        string name;
        try { name = System.Diagnostics.Process.GetProcessById((int)pid).ProcessName; } catch { name = "?"; }
        return name + ":" + pid;
    }
    public static string InputDesktop() {
        IntPtr desktop = OpenInputDesktop(0, false, 0x0001);
        if (desktop == IntPtr.Zero) return "unreadable:" + Marshal.GetLastWin32Error();
        var name = new StringBuilder(256);
        int needed;
        GetUserObjectInformation(desktop, 2, name, name.Capacity * 2, out needed);
        CloseDesktop(desktop);
        return name.ToString();
    }
}
'@
New-Item -ItemType Directory -Force $Evidence | Out-Null
$session = (Get-Process -Id $PID).SessionId
$cancelTool = Join-Path $PSScriptRoot 'windows-uac-consent-cancel.ps1'
$attemptScript = Join-Path $WorkDir 'uac-lab-wake-attempt.ps1'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'windows-uac-wake-attempt.ps1') -Destination $attemptScript -Force
$formScript = Join-Path $WorkDir 'uac-lab-foreground.ps1'
@(
    'Add-Type -AssemblyName System.Windows.Forms',
    '$form = New-Object System.Windows.Forms.Form',
    '$form.Text = ''uac-lab-foreground''',
    '$form.Width = 640; $form.Height = 480',
    '$form.Add_Shown({ $form.Activate() })',
    '[System.Windows.Forms.Application]::Run($form)'
) | Set-Content -LiteralPath $formScript -Encoding ascii
$psexec = Join-Path $WorkDir 'PsExec64.exe'
$psexecNote = 'downloaded'
try {
    Invoke-WebRequest -Uri 'https://live.sysinternals.com/PsExec64.exe' -OutFile $psexec -UseBasicParsing -TimeoutSec 60
} catch {
    $psexecNote = "download failed: $($_.Exception.Message)"
}
# A parked prompt is a flashing taskbar button. Runs 47226945790, 47229904225 and 47232785747 never parked one, and
# nothing recorded whether this session has a taskbar at all. Start the shell when it has none.
$explorerAtStart = @(Get-Process -Name explorer -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session }).Count
$taskbarAtStart = [UacLabPark]::HasTaskbar()
$taskbarNote = 'present'
if (-not $taskbarAtStart) {
    Start-Process -FilePath (Join-Path $env:windir 'explorer.exe') | Out-Null
    for ($i = 0; $i -lt 60 -and -not [UacLabPark]::HasTaskbar(); $i++) { Start-Sleep -Milliseconds 500 }
    $taskbarNote = if ([UacLabPark]::HasTaskbar()) { 'started explorer' } else { 'still none after starting explorer' }
    Start-Sleep -Seconds 3
}
$taskbarLine = 'taskbar: explorer_processes_at_start={0} taskbar_at_start={1} now={2} ({3})' -f $explorerAtStart, $taskbarAtStart, [UacLabPark]::HasTaskbar(), $taskbarNote
Write-Output $taskbarLine
$lockBefore = [UacLabPark]::ForegroundLockTimeout()
$idleAtStart = [UacLabPark]::IdleMilliseconds()
$lockSet = [UacLabPark]::SetForegroundLockTimeout(3600000)
$header = 'runner identity={0} session={1} foreground_at_start={2} input_desktop_at_start={3} parked_at_start={4} psexec={5} idle_ms_at_start={6} lock_timeout_ms={7} set_lock_timeout={8} lock_timeout_ms_after={9}' -f `
    [Security.Principal.WindowsIdentity]::GetCurrent().Name, $session, [UacLabPark]::Owner([UacLabPark]::GetForegroundWindow()), `
    [UacLabPark]::InputDesktop(), [UacLabPark]::Parked(), $psexecNote, $idleAtStart, $lockBefore, $lockSet, [UacLabPark]::ForegroundLockTimeout()
Write-Output $header

function Read-JournalStates([long]$sinceUnixMs) {
    if (-not (Test-Path -LiteralPath $JournalPath)) { return @() }
    @(Get-Content -LiteralPath $JournalPath | ForEach-Object {
            try { $record = $_ | ConvertFrom-Json -ErrorAction Stop } catch { return }
            if ($record.event.category -eq 'request' -and [long]$record.timestamp_unix_ms -ge $sinceUnixMs) { [string]$record.event.outcome.state }
        })
}

function Start-ForegroundWindow {
    $process = Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', $formScript -PassThru
    for ($i = 0; $i -lt 40; $i++) {
        $process.Refresh()
        if ($process.MainWindowHandle -ne [IntPtr]::Zero) { break }
        Start-Sleep -Milliseconds 250
    }
    if ($process.MainWindowHandle -ne [IntPtr]::Zero) { [void][UacLabPark]::SetForegroundWindow($process.MainWindowHandle) }
    Start-Sleep -Milliseconds 300
    [UacLabPark]::PressUnusedKey()
    Start-Sleep -Milliseconds 300
    $process
}

function Invoke-Round([string]$Way, [pscredential]$As, [string]$Label, [int]$WatchSeconds = 8) {
    $round = [ordered]@{ who = $Label; way = $Way }
    $startedUnixMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $form = Start-ForegroundWindow
    $round.foreground_before_request = [UacLabPark]::Owner([UacLabPark]::GetForegroundWindow())
    $log = Join-Path $WorkDir ('uac-lab-wake-{0}-{1}.log' -f $Label, $Way)
    Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue
    [UacLabPark]::PressUnusedKey()
    Start-Sleep -Milliseconds 200
    $round.idle_ms_before_request = [UacLabPark]::IdleMilliseconds()
    try {
        Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', $RequestScript, '-log', $log -Credential $As -WorkingDirectory $WorkDir | Out-Null
    } catch {
        $round.request_start = "failed: $($_.Exception.Message)"
    }
    # A first logon of a new account builds its profile before the script runs.
    $consent = $null
    for ($i = 0; $i -lt 120 -and -not $consent; $i++) {
        Start-Sleep -Milliseconds 500
        $consent = Get-Process -Name consent -ErrorAction SilentlyContinue
    }
    Start-Sleep -Seconds 3
    $round.consent = [bool]$consent
    $round.desktop_after_request = [UacLabPark]::InputDesktop()
    $round.parked_after_request = [UacLabPark]::Parked()
    $parked = $round.parked_after_request -gt 0 -and $round.desktop_after_request -eq 'Default'
    $round.parked = $parked
    if ($parked) {
        switch -Wildcard ($Way) {
            'none' { $round.calls = 'none' }
            'deadline' { $round.calls = 'none (waiting for the service)' }
            'runner-foreground' {
                # The attempt script in a child of the runner: the elevated administrator, not SYSTEM.
                $out = Join-Path $WorkDir 'uac-lab-wake-runner.txt'
                & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $attemptScript -Method foreground -Out $out | Out-Null
                $round.calls = if (Test-Path -LiteralPath $out) { (Get-Content -LiteralPath $out -Raw).Trim() } else { 'no output' }
            }
            'system-*' {
                $method = $Way.Substring(7)
                $out = Join-Path $WorkDir ('uac-lab-wake-system-{0}.txt' -f $method)
                Remove-Item -LiteralPath $out -ErrorAction SilentlyContinue
                if (Test-Path -LiteralPath $psexec) {
                    $psexecOutput = & $psexec -accepteula -nobanner -s -i $session powershell.exe -NoProfile -ExecutionPolicy Bypass -File $attemptScript -Method $method -Out $out 2>&1 | Out-String
                    $round.psexec_exit = $LASTEXITCODE
                    $round.calls = if (Test-Path -LiteralPath $out) { (Get-Content -LiteralPath $out -Raw).Trim() } else { 'no output: ' + $psexecOutput.Trim() }
                } else {
                    $round.calls = 'psexec unavailable'
                }
            }
        }
        $secure = $false
        $desktop = ''
        for ($i = 0; $i -lt ($WatchSeconds * 2) -and -not $secure; $i++) {
            Start-Sleep -Milliseconds 500
            $desktop = [UacLabPark]::InputDesktop()
            $secure = $desktop -eq 'Winlogon' -or $desktop -like 'unreadable:5'
            if ($Way -eq 'deadline' -and -not (Get-Process -Name consent -ErrorAction SilentlyContinue)) { break }
        }
        $round.desktop_after_wake = $desktop
        $round.parked_after_wake = [UacLabPark]::Parked()
        $round.consent_after_wake = [bool](Get-Process -Name consent -ErrorAction SilentlyContinue)
    }
    Start-Sleep -Seconds 2
    $states = Read-JournalStates $startedUnixMs
    $round.journal = $states -join ','
    $round.observed = $states -contains 'observed'
    $round.cancel = (@(& $cancelTool) -join ' ')
    for ($i = 0; $i -lt 20; $i++) {
        if ((Test-Path -LiteralPath $log) -and (Select-String -LiteralPath $log -Pattern '^(request failed|started elevated child)' -Quiet)) { break }
        Start-Sleep -Milliseconds 500
    }
    $round.request = if (Test-Path -LiteralPath $log) { ((Get-Content -LiteralPath $log) | Select-Object -Last 1) } else { 'no log' }
    if ($form) { Stop-Process -Id $form.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 2
    $result = [pscustomobject]$round
    Write-Output ('round {0}/{1}: consent={2} parked={3} foreground={4} idle_ms={5} desktop_after_request={6} desktop_after_wake={7} observed={8} journal=[{9}] calls={10} request={11}' -f `
            $result.who, $result.way, $result.consent, $result.parked, $result.foreground_before_request, $result.idle_ms_before_request, $result.desktop_after_request, `
            $result.desktop_after_wake, $result.observed, $result.journal, $result.calls, $result.request)
    $result
}

# Run 47229904225 held the foreground lock (timeout at its maximum, last input 0.2 s before each request) and still
# never parked a prompt. The lab's standard user gets a credential prompt; the PCs where prompts parked had an
# administrator get a Yes/No consent prompt from a filtered token. A second, disposable administrator account started
# through Secondary Logon has such a filtered token (runneradmin itself has none, see the probe step).
$adminUser = 'uaclabadmin'
$adminPassword = -join ((1..20) | ForEach-Object { [char](Get-Random -InputObject ([int[]](48..57) + [int[]](65..90) + [int[]](97..122))) }) + 'aZ9!'
net.exe user $adminUser $adminPassword /add /y | Out-Null
net.exe localgroup Administrators $adminUser /add | Out-Null
$adminCredential = New-Object System.Management.Automation.PSCredential($adminUser, (ConvertTo-SecureString $adminPassword -AsPlainText -Force))

$rounds = New-Object System.Collections.Generic.List[object]
function Add-Round($output) {
    $output | Where-Object { $_ -is [string] } | ForEach-Object { Write-Output $_ }
    $output | Where-Object { $_ -isnot [string] } | ForEach-Object { $rounds.Add($_) }
}
foreach ($identity in @(@{ label = 'admin'; credential = $adminCredential }, @{ label = 'standard'; credential = $Credential })) {
    $control = @(Invoke-Round 'none' $identity.credential $identity.label)
    Add-Round $control
    if (-not ($control | Where-Object { $_ -isnot [string] } | Select-Object -First 1).parked) {
        Write-Output ('{0}: the control prompt did not park, so the wake rounds are skipped for this account' -f $identity.label)
        continue
    }
    foreach ($way in @('runner-foreground', 'system-restore', 'system-syscommand', 'system-foreground', 'system-attach', 'system-switch')) {
        Add-Round @(Invoke-Round $way $identity.credential $identity.label)
    }
    # ADR 0055: the service ends a prompt that stayed parked for 120 s as a denial. Watch it do so.
    Add-Round @(Invoke-Round 'deadline' $identity.credential $identity.label 135)
}
[ordered]@{ header = $header; taskbar = $taskbarLine; rounds = $rounds } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Evidence 'wake-experiment.json') -Encoding utf8

# SPDX-License-Identifier: GPL-2.0-or-later
# Disposable UAC lab only (ADR 0056). Parks a real consent prompt on the taskbar and checks what the service's watch
# helper does with it under each parked-prompt setting.
#
# consent.exe (CuipWindowThread) asks "switch to the secure desktop?" through a minimized, flashing window unless the
# request carries no window and the requester may take the foreground. Every earlier lab request passed no window
# from a requester that could take the foreground, so no prompt ever parked (runs 47226945790 to 47235845561). Here
# the requester passes its own window, shown minimized without activation. CuipShouldConfirmBeforeAutoSwitchDesktop
# then parks the prompt because that window is not the foreground window and the foreground window (this script's
# form) carries no AllowConsentToStealFocus property.
#
# Round 'keep': `parked keep`. The prompt must park, stay parked and be journaled as parked_on_taskbar.
# Round 'unfold': `parked deny` (the default). The helper must post consent.exe's restore command
# (diagnostics row parked_unfolded), and the prompt must reach the secure desktop and the watcher (journal observed)
# without a parked notice. The lab then ends each prompt with ERROR_CANCELLED; nothing is ever approved.
# The script records evidence and never fails; windows-uac-parked-verdict.ps1 decides.
param(
    [Parameter(Mandatory)][string]$ServiceExe,
    [Parameter(Mandatory)][string]$JournalPath,
    [Parameter(Mandatory)][string]$DiagnosticsPath,
    [Parameter(Mandatory)][string]$WorkDir,
    [Parameter(Mandatory)][string]$Evidence
)
$ErrorActionPreference = 'Continue'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class UacLabParked {
    delegate bool EnumProc(IntPtr window, IntPtr parameter);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc callback, IntPtr parameter);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr window, StringBuilder name, int length);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll", SetLastError = true)] public static extern bool SetForegroundWindow(IntPtr window);
    [DllImport("user32.dll")] static extern IntPtr GetAncestor(IntPtr window, uint flags);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr GetProp(IntPtr window, string name);
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool GetUserObjectInformation(IntPtr handle, int index, StringBuilder info, int length, out int needed);
    [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr handle);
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
    // The property consent.exe reads on the foreground root window; 1 lets it switch without asking.
    public static long StealFocusProperty() {
        IntPtr foreground = GetForegroundWindow();
        if (foreground == IntPtr.Zero) return -1;
        return GetProp(GetAncestor(foreground, 2), "AllowConsentToStealFocus").ToInt64();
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
$cancelTool = Join-Path $PSScriptRoot 'windows-uac-consent-cancel.ps1'

# The requester runs as a disposable administrator through Secondary Logon, so Windows shows the Yes/No consent
# prompt from a filtered token, as on the PCs where prompts parked.
$requestScript = Join-Path $WorkDir 'uac-lab-parked-request.ps1'
@'
param([Parameter(Mandatory)][string]$log)
$ErrorActionPreference = 'Stop'
"script started: temp={0}" -f $env:TEMP | Out-File -FilePath $log -Append -Encoding utf8
trap {
    "script failed: {0}" -f $_.Exception.Message | Out-File -FilePath $log -Append -Encoding utf8
    exit 4
}
# Add-Type compiles into the temporary folder. Secondary Logon hands this process the runner account's
# environment, so TEMP names that account's folder, which this account cannot write (lab run on 76c95e2:
# "Access is denied"). Use a folder of this account's own beside the log instead.
$env:TEMP = Join-Path (Split-Path -Parent $log) ('uac-lab-temp-' + [Environment]::UserName)
$env:TMP = $env:TEMP
New-Item -ItemType Directory -Force $env:TEMP | Out-Null
"temp now: {0}" -f $env:TEMP | Out-File -FilePath $log -Append -Encoding utf8
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class UacLabOwnedRequest {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct ShellExecuteInfo {
        public int Size; public uint Mask; public IntPtr Window;
        public string Verb; public string File; public string Parameters; public string Directory;
        public int Show; public IntPtr Instance; public IntPtr IdList; public string Class;
        public IntPtr ClassKey; public uint HotKey; public IntPtr IconOrMonitor; public IntPtr Process;
    }
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool ShellExecuteExW(ref ShellExecuteInfo info);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateWindowExW(uint exStyle, string className, string title, uint style, int x, int y, int width, int height, IntPtr parent, IntPtr menu, IntPtr instance, IntPtr param);
    [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr window, int command);
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("kernel32.dll")] static extern uint GetProcessId(IntPtr process);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    public static IntPtr Window;
    public static string CreateOwnWindow() {
        // WS_OVERLAPPEDWINDOW, shown minimized without activation (SW_SHOWMINNOACTIVE). The first ShowWindow of a
        // process started hidden takes the start-up show state instead, so it is called twice.
        Window = CreateWindowExW(0, "Static", "uac-lab-parked-requester", 0x00CF0000, 0, 0, 320, 200, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        if (Window == IntPtr.Zero) return "window failed: code=" + Marshal.GetLastWin32Error();
        ShowWindow(Window, 7);
        ShowWindow(Window, 7);
        return "window=0x" + Window.ToInt64().ToString("x") + " foreground_is_window=" + (GetForegroundWindow() == Window);
    }
    public static string Request() {
        var info = new ShellExecuteInfo();
        info.Size = Marshal.SizeOf(typeof(ShellExecuteInfo));
        info.Mask = 0x00000040 | 0x00000100 | 0x00000400;
        info.Window = Window;
        info.Verb = "runas";
        info.File = "cmd.exe";
        info.Parameters = "/c timeout /t 100 /nobreak";
        info.Show = 0;
        if (!ShellExecuteExW(ref info)) return "request failed: code=" + Marshal.GetLastWin32Error();
        uint pid = info.Process == IntPtr.Zero ? 0 : GetProcessId(info.Process);
        if (info.Process != IntPtr.Zero) CloseHandle(info.Process);
        return "started elevated child pid=" + pid;
    }
}
"@
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
"user={0} session={1}" -f $identity.Name, (Get-Process -Id $PID).SessionId | Out-File -FilePath $log -Append -Encoding utf8
[UacLabOwnedRequest]::CreateOwnWindow() | Out-File -FilePath $log -Append -Encoding utf8
[UacLabOwnedRequest]::Request() | Out-File -FilePath $log -Append -Encoding utf8
'@ | Set-Content -LiteralPath $requestScript -Encoding ascii

$formScript = Join-Path $WorkDir 'uac-lab-parked-foreground.ps1'
@(
    'Add-Type -AssemblyName System.Windows.Forms',
    '$form = New-Object System.Windows.Forms.Form',
    '$form.Text = ''uac-lab-parked-foreground''',
    '$form.Width = 640; $form.Height = 480',
    '$form.Add_Shown({ $form.Activate() })',
    '[System.Windows.Forms.Application]::Run($form)'
) | Set-Content -LiteralPath $formScript -Encoding ascii

$adminUser = 'uaclabparked'
$adminPassword = -join ((1..20) | ForEach-Object { [char](Get-Random -InputObject ([int[]](48..57) + [int[]](65..90) + [int[]](97..122))) }) + 'aZ9!'
net.exe user $adminUser $adminPassword /add /y | Out-Null
net.exe localgroup Administrators $adminUser /add | Out-Null
$adminCredential = New-Object System.Management.Automation.PSCredential($adminUser, (ConvertTo-SecureString $adminPassword -AsPlainText -Force))

function Read-JournalStates([long]$SinceUnixMs) {
    if (-not (Test-Path -LiteralPath $JournalPath)) { return @() }
    @(Get-Content -LiteralPath $JournalPath | ForEach-Object {
            try { $record = $_ | ConvertFrom-Json -ErrorAction Stop } catch { return }
            if ($record.event.category -eq 'request' -and [long]$record.timestamp_unix_ms -ge $SinceUnixMs) { [string]$record.event.outcome.state }
        })
}

function Read-DiagnosticKinds([long]$SinceUnixMs) {
    if (-not (Test-Path -LiteralPath $DiagnosticsPath)) { return @() }
    try {
        $stream = [IO.File]::Open($DiagnosticsPath, 'Open', 'Read', 'ReadWrite')
        $reader = New-Object IO.StreamReader($stream)
        $text = $reader.ReadToEnd()
        $reader.Close()
    } catch { return @("unreadable: $($_.Exception.Message)") }
    @($text -split "`n" | Where-Object { $_.Trim() } | ForEach-Object {
            try { $row = $_ | ConvertFrom-Json -ErrorAction Stop } catch { return }
            if ([long]$row.unix_millis -ge $SinceUnixMs -and [string]$row.kind -like 'parked_*') {
                $detail = if ($row.reason) { ":$($row.reason)" } elseif ($row.count) { ":$($row.count)" } else { '' }
                "$($row.kind)$detail"
            }
        })
}

function Set-ParkedPolicy([string]$Policy) {
    # A running service takes this setting only from an elevated split-token CLI (TokenElevationTypeFull). The
    # runner's built-in administrator has no split token, so the lab changes the setting while the service is
    # stopped, the same path an installer or a stopped service uses, and starts the service again. The new helper
    # receives the setting before it counts parked windows.
    $stop = (& $ServiceExe stop 2>&1 | Out-String).Trim()
    $stopExit = $LASTEXITCODE
    for ($i = 0; $i -lt 30; $i++) {
        if ((& $ServiceExe status 2>&1 | Out-String) -match '"state":"stopped"') { break }
        Start-Sleep -Seconds 1
    }
    $set = (& $ServiceExe parked $Policy 2>&1 | Out-String).Trim()
    $setExit = $LASTEXITCODE
    $start = (& $ServiceExe start 2>&1 | Out-String).Trim()
    $running = $false
    for ($i = 0; $i -lt 40; $i++) {
        if ((& $ServiceExe status 2>&1 | Out-String) -match '"state":"running"') { $running = $true; break }
        Start-Sleep -Seconds 2
    }
    # Let the watch helper start and take its first census.
    Start-Sleep -Seconds 5
    "parked $Policy -> stop_exit=$stopExit set_exit=$setExit running=$running set=[$set] start=[$start] stop=[$stop]" -replace '\s+', ' '
}

function Invoke-ParkedRound([string]$Name, [string]$Policy) {
    $round = [ordered]@{ name = $Name; policy = $Policy }
    $round.set_policy = Set-ParkedPolicy $Policy
    $startedUnixMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $form = Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', $formScript -PassThru
    for ($i = 0; $i -lt 40; $i++) {
        $form.Refresh()
        if ($form.MainWindowHandle -ne [IntPtr]::Zero) { break }
        Start-Sleep -Milliseconds 250
    }
    if ($form.MainWindowHandle -ne [IntPtr]::Zero) { [void][UacLabParked]::SetForegroundWindow($form.MainWindowHandle) }
    Start-Sleep -Milliseconds 500
    $round.foreground = [UacLabParked]::Owner([UacLabParked]::GetForegroundWindow())
    $round.steal_focus_property = [UacLabParked]::StealFocusProperty()
    $log = Join-Path $WorkDir ('uac-lab-parked-{0}.log' -f $Name)
    Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue
    try {
        Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', $requestScript, '-log', $log -Credential $adminCredential -LoadUserProfile -WorkingDirectory $WorkDir | Out-Null
        $round.request_start = 'started'
    } catch {
        $round.request_start = "failed: $($_.Exception.Message)"
    }
    # A first logon of a new account builds its profile before the script runs.
    $consent = $null
    for ($i = 0; $i -lt 120 -and -not $consent; $i++) {
        Start-Sleep -Milliseconds 500
        $consent = Get-Process -Name consent -ErrorAction SilentlyContinue
    }
    $round.consent = [bool]$consent
    $round.consent_version = if ($consent) { try { (Get-Item (Join-Path $env:windir 'System32\consent.exe')).VersionInfo.FileVersion } catch { 'unreadable' } } else { '' }
    # Watch for 12 s: did a parked window show on the user's desktop, was it still there at the end, and did the
    # prompt reach the secure desktop (the input desktop reads as unreadable:5 or Winlogon from here)?
    $samples = New-Object System.Collections.Generic.List[string]
    $parkedSeen = $false
    $secureSeen = $false
    $parkedAtEnd = $false
    for ($i = 0; $i -lt 48 -and $consent; $i++) {
        $desktop = [UacLabParked]::InputDesktop()
        $parked = [UacLabParked]::Parked()
        if ($parked -gt 0 -and $desktop -eq 'Default') { $parkedSeen = $true }
        if ($desktop -eq 'Winlogon' -or $desktop -eq 'unreadable:5') { $secureSeen = $true }
        $parkedAtEnd = $parked -gt 0 -and $desktop -eq 'Default'
        $samples.Add(('{0}:{1}' -f $desktop, $parked))
        Start-Sleep -Milliseconds 250
    }
    $round.parked_seen = $parkedSeen
    $round.parked_at_end = $parkedAtEnd
    $round.secure_seen = $secureSeen
    $round.samples = (($samples | Select-Object -Unique) -join ' ')
    Start-Sleep -Seconds 2
    $round.journal = @(Read-JournalStates $startedUnixMs)
    $round.diagnostics = @(Read-DiagnosticKinds $startedUnixMs)
    $round.cancel = @(& $cancelTool)
    for ($i = 0; $i -lt 20; $i++) {
        if ((Test-Path -LiteralPath $log) -and (Select-String -LiteralPath $log -Pattern '^(request failed|started elevated child)' -Quiet)) { break }
        Start-Sleep -Milliseconds 500
    }
    $round.request = if (Test-Path -LiteralPath $log) { @(Get-Content -LiteralPath $log) } else { @('no log') }
    Stop-Process -Id $form.Id -Force -ErrorAction SilentlyContinue
    Get-Process -Name consent -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    Write-Output ('parked round {0}: consent={1} parked_seen={2} parked_at_end={3} secure_seen={4} foreground={5} steal_focus={6} journal=[{7}] diagnostics=[{8}] cancel=[{9}] request=[{10}] samples={11}' -f `
            $Name, $round.consent, $round.parked_seen, $round.parked_at_end, $round.secure_seen, $round.foreground, $round.steal_focus_property, `
        ($round.journal -join ','), ($round.diagnostics -join ','), ($round.cancel -join ' '), ($round.request -join ' | '), $round.samples)
    [pscustomobject]$round
}

$results = New-Object System.Collections.Generic.List[object]
foreach ($round in @(@{ name = 'keep'; policy = 'keep' }, @{ name = 'unfold'; policy = 'deny' })) {
    try {
        $output = @(Invoke-ParkedRound $round.name $round.policy)
        $output | Where-Object { $_ -is [string] } | ForEach-Object { Write-Output $_ }
        $output | Where-Object { $_ -isnot [string] } | ForEach-Object { $results.Add($_) }
    } catch {
        Write-Output "parked round $($round.name) stopped: $($_.Exception.Message)"
    }
}
# Leave the default setting behind for later steps.
Write-Output (Set-ParkedPolicy 'deny')
[ordered]@{ rounds = $results } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $Evidence 'parked-unfold.json') -Encoding utf8

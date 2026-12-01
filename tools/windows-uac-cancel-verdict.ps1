# SPDX-License-Identifier: GPL-2.0-or-later
# Verdict for the lab's ADR 0055 check, from this run's evidence only. The ended
# prompt counts as cancelled only when exactly one consent.exe exited with the
# code the lab gave it, the requester logged a failed request and never an
# elevated child, and the next request still reached the watcher.
param(
    [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$CancelResult,
    [Parameter(Mandatory)][string]$RequestLogPath,
    [switch]$NextRequestObserved
)
$ErrorActionPreference = 'Stop'
$lines = @($CancelResult | Where-Object { $_ -ne 'none' })
$exited = $lines.Count -eq 1 -and $lines[0] -match '^pid=\d+ exited:1223$'
$failed = $false
$elevated = $false
if (Test-Path -LiteralPath $RequestLogPath) {
    foreach ($line in (Get-Content -LiteralPath $RequestLogPath)) {
        if ($line -match '^request failed:') { $failed = $true }
        if ($line -match '^started elevated child') { $elevated = $true }
    }
}
$verified = $exited -and $failed -and -not $elevated -and $NextRequestObserved.IsPresent
"cancel_verified=$($verified.ToString().ToLowerInvariant())"

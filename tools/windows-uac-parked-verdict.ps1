# SPDX-License-Identifier: GPL-2.0-or-later
# Verdict for the lab's ADR 0056 check, from windows-uac-parked-unfold.ps1's evidence only.
# 'keep' must show that the lab really parked a prompt: the window was seen on the user's desktop, was still there at
# the end of the watch, the service journaled parked_on_taskbar and never observed it, and the helper did not unfold it.
# 'unfold' must show the helper unfolding it: a parked_unfolded diagnostics row, the prompt on the secure desktop and
# observed by the watcher, and no parked notice. Both requests must end failed (the lab cancels), never elevated.
param([Parameter(Mandatory)][string]$EvidencePath)
$ErrorActionPreference = 'Stop'

function Test-Request([object]$Round) {
    $lines = @($Round.request)
    $failed = @($lines | Where-Object { $_ -match '^request failed:' }).Count -gt 0
    $elevated = @($lines | Where-Object { $_ -match '^started elevated child' }).Count -gt 0
    $failed -and -not $elevated
}

$reproduced = $false
$unfolded = $false
if (Test-Path -LiteralPath $EvidencePath) {
    $evidence = Get-Content -LiteralPath $EvidencePath -Raw | ConvertFrom-Json
    $keep = @($evidence.rounds | Where-Object { $_.name -eq 'keep' }) | Select-Object -First 1
    $unfold = @($evidence.rounds | Where-Object { $_.name -eq 'unfold' }) | Select-Object -First 1
    if ($keep) {
        $journal = @($keep.journal)
        $diagnostics = @($keep.diagnostics)
        $reproduced = [bool]$keep.consent -and [bool]$keep.parked_seen -and [bool]$keep.parked_at_end -and
            ($journal -contains 'parked_on_taskbar') -and -not ($journal -contains 'observed') -and
            -not (@($diagnostics | Where-Object { $_ -like 'parked_unfolded*' }).Count -gt 0) -and (Test-Request $keep)
    }
    if ($unfold) {
        $journal = @($unfold.journal)
        $diagnostics = @($unfold.diagnostics)
        $unfolded = [bool]$unfold.consent -and [bool]$unfold.secure_seen -and -not [bool]$unfold.parked_at_end -and
            (@($diagnostics | Where-Object { $_ -like 'parked_unfolded*' }).Count -gt 0) -and
            ($journal -contains 'observed') -and -not ($journal -contains 'parked_on_taskbar') -and (Test-Request $unfold)
    }
}
"parked_reproduced=$($reproduced.ToString().ToLowerInvariant())"
"parked_unfold_verified=$(($reproduced -and $unfolded).ToString().ToLowerInvariant())"

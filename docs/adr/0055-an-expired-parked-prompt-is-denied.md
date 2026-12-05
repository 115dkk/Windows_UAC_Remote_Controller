<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
# ADR 0055: An expired parked prompt is denied

Status: implemented source. Unit tests ran on the development PC; the Windows
UAC lab checks what ending consent.exe does to a request. Not yet observed on
hardware with a parked prompt.

## Evidence

- On 2026-11-22 a prompt parked on the taskbar at 02:16 and nobody clicked it.
  Later elevation requests on that PC, the updater's among them, queued behind
  it: Windows shows one consent prompt at a time and queues the rest.
  The phone cannot answer a parked prompt (ADR 0051), so a PC whose owner is
  away stays without elevation until someone sits down at it.
- On 2026-12-01 at 08:47:59 a "Windows PowerShell 5.1" prompt parked the same
  way while the owner was away, and the phone showed only the parked notice.
- `diagnostics.jsonl` on the development PC holds 26 captured secure-desktop
  requests that nobody answered between 2026-09-21 and 2026-11-11. Each ended
  as `cancelled` between 115 and 121 seconds after `observed`: Windows closes
  an unanswered secure-desktop prompt by itself after about two minutes. The
  service's own lease expiry never fired (no `expired` row in 6697). A parked
  prompt is the only kind that stays.

## Decision

1. The watch helper keeps, for every parked window it counts, the window
   handle, the owning process ID and that process's creation time, and the
   instant it first counted that window. A helper restart forgets these and
   starts counting again.
2. When the service's policy is `DenyAfterDeadline` and every parked window a
   consent.exe owns has been counted for at least 120 seconds
   (`PARKED_DEADLINE`, the same time Windows gives a secure-desktop prompt),
   the helper ends that consent.exe as a denial:
   - It first reopens the input desktop. If the input desktop is now Winlogon
     (the owner clicked the shield and the prompt went to the secure desktop),
     it does nothing this cycle; that prompt becomes an ordinary phone request.
   - It opens the process with query, synchronize and terminate rights and
     checks on that same handle the system consent.exe image, the user's
     session, 64-bit, the creation time and that it is still running.
   - It calls `TerminateProcess` with `ERROR_CANCELLED` (1223), the result a
     click on "No" gives the requesting program. No other exit code is ever
     used: a zero exit code from consent.exe could read as consent.
   - It waits up to two seconds for the process to exit. Only an observed exit
     counts as success. A window that disappears while consent.exe keeps
     running would hide the notice and leave the queue blocked.
   - Each process is attempted once per helper run. A failure leaves the
     prompt as it is today and is reported as `ParkedCloseFailed` with the
     step that failed.
3. The service journals each ended prompt as the existing
   `RequestOutcome::Expired`, which the PC history shows as "요청 시간 만료". It
   is not recorded as a denial: nobody denied it. A new journal variant would
   make an older build clear its journal and reject the management snapshot.
   A failure is written to `diagnostics.jsonl` as `parked_close_failed`.
4. The policy is a PC setting. `DenyAfterDeadline` is the default; the owner
   can choose `KeepWaiting`, which keeps the behaviour before this ADR. It is
   stored as the DWORD `ParkedPromptHandling` under
   `HKLM\SOFTWARE\dkk115\UacRemoteController\Service` (1 deny, 2 keep; any
   other or missing value reads as deny). It is not a file in the trust
   directory: an older build refuses a trust directory that holds a file name
   it does not know. Changing it goes through the elevated CLI like every
   other service setting (`uac-service.exe parked deny|keep`).
5. The service sends the policy to every helper it starts, before any apply,
   and again whenever the setting changes. A helper that has not received it
   keeps parked prompts, so a mismatch can only fall back to today's behaviour.

## Why not a window message

Amended 2026-12-06 by
[ADR 0056](0056-a-parked-prompt-is-unfolded-onto-the-secure-desktop.md): the
disassembly of consent.exe now shows what its interim window does with
`WM_SYSCOMMAND`/`SC_RESTORE` (it unfolds the prompt) and with `WM_CLOSE` (the
request fails with 1223). The helper posts the restore command first; the deny
below still ends the process, the way verified on hardware on 2026-12-04.

The parked window is a minimized window of consent.exe. Posting it a close or
restore message would need write access to the user's desktop, and nothing
shows what consent.exe does with it; a destroyed window with consent.exe still
waiting is the worst outcome named above. Ending the process has a visible,
checkable result, and the UAC lab already dismissed prompts that way. AGENTS.md
forbids input injection, and neither approach synthesizes input.

## Protocol model

A parked prompt was never a request: it has no binding, no phone decision and
no lease. Ending it as a denial lies outside the request and lease models, like
the parked notice of ADR 0051. The Tamarin source bindings for `watch.rs`,
`watch_transition.rs` and `peer_runtime.rs` were re-hashed with a review
section in `security/tamarin/README.md`; no theorem, rule, canary or expected
verdict changed.

## Consequences

- An owner who is away gets the PC's elevation back two minutes after a prompt
  parks. The program that asked receives the same error as a click on "No".
- An owner at the PC who clicks the shield within two minutes still gets the
  prompt on the secure desktop and on the phone.
- The phone notice still says the prompt is waiting on the taskbar; it is true
  for those two minutes and disappears when the count drops. The phone does not
  know the PC's setting, so the notice makes no promise about the deadline.
- The Windows UAC lab cannot park a prompt. It ends its secure-desktop prompt
  the same way and fails unless consent.exe exits with 1223, the requester
  logs a failed request and no elevated child, and a second request reaches
  the watcher.
- ADR 0051 decision 5 cited an AGENTS.md rule that was removed on 2026-11-22.

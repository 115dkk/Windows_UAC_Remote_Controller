<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
# ADR 0056: A parked prompt is unfolded onto the secure desktop

Status: implemented source. Unit tests ran on the development PC; the Windows
UAC lab parks a real prompt and checks both settings. Not yet observed on
hardware.

Amends ADR 0051 (its claim that only a real click wakes a parked prompt) and
ADR 0055 (its section "Why not a window message").

## Evidence

On 2026-12-06 another agent on the owner's PC ran the same command twice from
the same shell and account: `Start-Process pwsh -Verb RunAs -WindowStyle Hidden`.
The 06:11:22 request went to the secure desktop and the phone approved it. The
06:14:12 request parked on the taskbar and ADR 0055 denied it two minutes later.
Nobody touched the PC for either request. Between them that agent started and
shut down a GUI program (REW). So the requester's account, which an earlier
note suspected, is not what parks a prompt.

consent.exe, appinfo.dll and windows.storage.dll 10.0.26100.9949 from that PC
were disassembled with Microsoft's public symbols. The chain is:

1. In the requesting process, `windows.storage!AicLaunchAdminProcess` asks
   `user32!NtUserCanCurrentThreadChangeForeground` (export ordinal 2533,
   through `HostProcessHasForegroundRight`) whether this thread may take the
   foreground. If it may, it sets start flag `0x10`.
2. AppInfo carries that flag to consent.exe (`AipLaunchProcessWithIdentity
   Implementation` turns it into `0x800`, `AipSetFixedParams` into consent
   flag `0x10`) together with the window the requester passed, if any.
3. `consent!CuipWindowThread` skips the question below only when the request
   carries no window and flag `0x10` is set. Otherwise
   `CuipShouldConfirmBeforeAutoSwitchDesktop` answers "switch without asking"
   when there is no foreground window, when the requester's window or one of
   its parents is the foreground window, when that window lies in a special
   window band, or when the foreground root window has the property
   `AllowConsentToStealFocus` set to 1. In every other case it asks.
4. Asking is `CuipAskUserForSwitch`: a thread creates the minimized, flashing
   window of class `$$$Secure UAP Dummy Window Class For Interim Dialog` and
   waits for it to end. `InterimDialogWndProc` handles two messages.
   `WM_SYSCOMMAND` with `SC_RESTORE` (what a click on the taskbar button sends)
   destroys the window; the wait returns TRUE and consent.exe switches to the
   secure desktop. `WM_CLOSE` marks the window closed; consent.exe then fails
   the request with `ERROR_CANCELLED` (1223).

At 06:14 the requester was a hidden PowerShell that passed no window and could
not take the foreground, and the foreground window had become a shell window
(ShellExperienceHost was in front at 06:20). Which branch let the 06:11 request
through is not logged.

Every earlier lab request passed no window from a requester that could take
the foreground, so it skipped the question; that is why four lab runs
(47226945790 to 47235845561) never parked a prompt. The attempts of 2026-11-15
(ADR 0051) ran from a non-elevated shell. `SetForegroundWindow` is not what
the interim window listens to, and User Interface Privilege Isolation drops
`WM_SYSCOMMAND` from a medium-integrity process to consent.exe's window, which
runs as SYSTEM.

## Decision

1. Under the default setting (`DenyAfterDeadline`, `uac-service.exe parked
   deny`), the watch helper answers consent.exe's question for every parked
   window it newly counts. It runs on a fresh worker thread assigned to the
   user's input desktop, and only after it has rechecked that the window still
   has the exact interim class, is owned by the same thread and process, and
   that the process is the system consent.exe, 64-bit, in the helper's
   session, with the counted creation time and still running. It then posts
   that one window `WM_SYSCOMMAND` with `SC_RESTORE` and nothing else. It
   never sends a message, never synthesizes input and opens the process with
   query and synchronize rights only.
2. Each window gets one attempt per helper run. A window the helper posted to
   is not counted as parked in that cycle, so no phone notice goes out for it.
   The prompt then reaches the secure desktop, the existing watcher captures
   it, and the phone gets an ordinary request. Approving or denying still takes
   the phone's signed decision or a click at the PC.
3. A window still counted at a later census is reported once as
   `parked_unfold_failed` with reason `still_parked`, counted again, and left
   to ADR 0051's notice and ADR 0055's two-minute deny, which keeps its
   process termination unchanged. A failed recheck or post is reported the
   same way with `identity_changed` or `post_failed`.
4. Successful posts are written to `diagnostics.jsonl` as `parked_unfolded`
   with the count. Nothing new goes to the activity journal: a new journal
   variant would make an older build clear its journal (ADR 0055).
5. `KeepWaiting` (`parked keep`) leaves parked windows exactly as before, and
   so does a helper that has not received the setting. No registry value or
   CLI word changes; the PC setting's description now says the default first
   unfolds the prompt.

## Why this is allowed

The helper answers the one question consent.exe asks before it switches
desktops. Windows itself skips that question whenever the requester may take
the foreground, so the result is a state Windows already produces. The secure
desktop, the consent decision and Windows policy are untouched: the UAC
decision is still made on the secure desktop by the phone's signed decision or
a person. The message is not input: it goes to one window whose owner was just
verified, from a SYSTEM process to a SYSTEM window. AGENTS.md forbids input
injection and any local generic approval API, and this adds neither.

What Windows' question protects is a person at the PC: without it a program in
the background can bring the secure desktop up while they are typing. After
this ADR that happens under the default setting, as it already does for any
requester that holds the foreground right. An owner who prefers Windows'
behaviour chooses `parked keep`.

## Protocol model

A parked prompt is still not a request until it reaches the secure desktop,
where the existing request and lease models apply unchanged. The Tamarin
source bindings for `watch.rs` and `watch_transition.rs` were re-hashed with a
review section in `security/tamarin/README.md`; no theorem, rule, canary or
expected verdict changed.

## Consequences

- A prompt that would have parked reaches the phone as an ordinary request
  within about a second, under the default setting.
- The Windows UAC lab now parks a prompt on purpose: its requester passes its
  own window, shown minimized without activation. With `parked keep` the
  prompt must stay parked and be journaled as `parked_on_taskbar`; with the
  default the lab must see `parked_unfolded`, the secure desktop and an
  `observed` request with no parked notice. The job fails otherwise.
- The analysis covers consent.exe 10.0.26100.9949. A Windows update that
  changes `InterimDialogWndProc` shows up as `still_parked` in diagnostics and
  as a failing lab run, and the notice and deny still apply.

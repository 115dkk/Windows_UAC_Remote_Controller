<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
# ADR 0057: The web views get no browser permissions and no browser keys

Status: implemented source with unit and source-binding tests. Not observed on
a phone or a PC.

## Evidence

The phone app holds Android's CAMERA permission for its native QR scanner.
Wry's Android `RustWebChromeClient.onPermissionRequest` handles a resource that
the app leaves at `Default` by granting it whenever the app already holds the
matching Android permission. So once the user has allowed the scanner, a
page's `getUserMedia({ video: true })` gets the camera without any prompt.
On Windows, WebView2 answers that request, and requests for the microphone,
location, notifications, clipboard reads and the rest, with its own prompt.

The interface uses none of these APIs: `ui/src` calls no `navigator.clipboard`,
`mediaDevices`, `geolocation`, `Notification`, fullscreen or pointer lock.
Only a script that got past the content security policy and the local
navigation filter could ask.

The Windows window also keeps WebView2's browser shortcuts. F5 and Ctrl+R
reload the whole interface, Ctrl+P opens a print dialog, Ctrl+F a find bar,
Alt+Left goes back in history. None of them belongs in this app.

Tauri 2.12 added the permission handler (`Builder::on_permission_request`) and
2.13 the `browserAcceleratorKeys` window setting, which maps to WebView2's
`AreBrowserAcceleratorKeysEnabled`. Release 1.16.0 already ships both.

## Decision

The app-wide permission handler answers `Deny` for every kind. On Android a
denied resource is never granted. On Windows the prompt never appears.

The main window sets `browserAcceleratorKeys` to `false`. WebView2 keeps the
editing and movement keys (Ctrl+C, Ctrl+V, Ctrl+X, Ctrl+A, Ctrl+Z, Ctrl+Y,
Home, End, Page Up, Page Down) and Tab. Zoom keys were already off, because
Tauri leaves `zoomHotkeysEnabled` false. Android ignores the setting.

## Limits

Tauri calls the handler only while it can find the web view by label, and
answers `Default` when it cannot. A page asks only after its web view is
registered. A retired Android view never reaches Tauri: the patched Wry
answers `Deny` for a view whose physical registration is no longer current
(`vendor/wry/src/android/binding.rs`, `onPermissionRequestNative`).

WebView2 keeps a permission the user has already allowed in its profile and
does not ask the handler again. The interface never asked, so no profile holds
one.

## What else 2.13 offered

The rest of the review is recorded where the next upgrade will look.
`vendor/ANDROID_LIFECYCLE_PATCHES.md` says why `RunEvent::ActivityRequested`,
`WebviewWindowBuilder::activity_id` and `run_mobile_plugin_with_webview` do not
replace the lifecycle patch, and `vendor/wry/LOCAL_PATCH.md` why the Wry
compatibility patch is still needed.

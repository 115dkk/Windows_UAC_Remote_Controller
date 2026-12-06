# Android lifecycle dependency patch set

Status: patch implementation in progress; not an acceptance record.

ROOT reproduced a real product failure at e423727 / CI34491620757: after actual
native shutdown and Activity finish, the next genuine MainActivity had no
attached WebView. Initial load, configuration recreation and native shutdown
completed before this failure. Preventing implicit process exit preserves the
background owner but cannot alone restore the presentation window.

The public pinned APIs select an available Activity or create a new Activity;
they cannot require a particular existing registration. Android IPC also loses
physical-view identity before queued mobile plugin commands reach Kotlin. The
patch must provide explicit existing-Activity attachment plus immutable native
view provenance, while retaining the existing controller/authentication owners.

## Upstream source provenance

ROOT extracted only the following locally cached official crate archives after
checking each SHA-256 against Cargo.lock and checking every archive member path.
No version upgrade, package-source replacement or registry-cache edit occurred.
Original package licensing and notices are retained.

| Package | Official crate SHA-256 |
| --- | --- |
| tao 0.35.3 | d1c93047acf68669466a34690ac58cca7010bd1b201e1ec86f1fd0a75d3dd4a9 |
| tauri-runtime-wry 2.11.4 | 4e6fac707727b7a2f48e4ded90976324267371073edbb415ffb73bb0458d203f |
| tauri 2.11.5 | 667b20e2726d572dea2de7370da16e188eb06008faf9a92fab7cdc46791190b5 |

Existing vendored wry 0.55.1 retains its own LOCAL_PATCH.md history.

### 2026-12-06: re-applied onto tauri 2.13

tauri 2.13 is the first release whose Linux backend no longer pulls in glib
< 0.20 (RUSTSEC-2024-0429), so the stack moved up. ROOT took each local patch
as the difference between the official old crate and its vendored copy and
re-applied it onto the official new crate, extracted from the local Cargo cache
after Cargo checked it against the crates.io index. Hunks that did not apply or
applied at the wrong place were ported by hand to the new upstream code; each
crate's dated notes list what was adapted. The invariants below are unchanged.

| Package | Official crate SHA-256 |
| --- | --- |
| tao 0.38.0 | 018765afffb658648fbdfa825af8f117ceee0499296811802d8359663932e7b7 |
| tauri-runtime-wry 2.13.0 | 34a8d0c102664aaec2d2bfc4e8c4375e253a4192f574bb4352517c152643c6a8 |
| tauri 2.13.0 | ad570590a6620bd7a767910958cdc581308bef2ccae4a2b794f0347aa5169b75 |
| wry 0.58.2 | a9fadb3ce0a4ec6f7acddf364af8bbf14f5a1e532e5d5eed3b8141cdd3b3a774 |
| tauri-codegen 2.8.0 | 96c0e6d4ad77790f6da7ac445f1a8908211785e5324bb6a9662582f3ac127231 |

The tauri-codegen override was removed later the same day; Cargo now takes the
official 2.8.0 with the checksum above (docs/adr/0050, amendment).

Adaptations in tao and tauri that upstream's changes forced:

- tao 0.38 dropped `once_cell`; the lease module uses `std::sync::LazyLock`. Its
  new per-window lifecycle events and `ActivityRequested` carry the patch's u64
  logical generation, and `Window::drop` no longer releases the one-shot claim.
- tauri-runtime-wry 2.13 already reports window creation through a mandatory
  `Sender<Result<()>>`, so the patch's own completion channel was dropped.
- tauri 2.13 moved pending mobile calls to `mobile_response.rs` and added
  contextual mobile calls. Android dispatch keeps the patch's bounded map (64),
  checked IDs and drop cancellation; iOS keeps upstream's `PendingCallGuard`.
  The new `Invoke` constructor takes an Activity; `originatingWebView` is a
  defaulted last parameter.
- Upstream renamed the first-Activity native entries (`onFirstActivityCreate`,
  `onFirstActivityCreateWry`); Kotlin forwards to them in the old order, Wry's
  endpoint before the Rust app thread.

None of this has been checked on an Android device. The Android lifecycle CI
must pass before release.

### Upstream 2.13 counterparts, and why they do not replace the patch

tauri 2.13 added two features aimed at the same failures. Neither carries the
physical identity the invariants below require, so the patch stays.

- `RunEvent::ActivityRequested` with `WebviewWindowBuilder::activity_id`
  attaches a window to an Activity that has none, which is the failure ROOT
  reproduced at e423727. The id is `WryActivity.id`: the saved-state or intent
  `__wryActivityId`, else `hashCode()`. tao keeps it across configuration
  recreation on purpose (`ndk_glue.rs`: "the activity keeps its ID when it is
  recreated"), so it names a logical Activity, not a physical generation, and
  a `hashCode()` can come back on a later instance. Selecting by it is the ID
  reconstruction the first invariant rules out.
- `PluginHandle::run_mobile_plugin_with_webview` hands Kotlin the Activity of
  a `Webview` looked up by label when the call is dispatched. A JavaScript
  `invoke` of a mobile plugin command still reaches Kotlin with no origin at
  all (`webview/mod.rs` passes `None` to `plugin::mobile::run_command`).
  `DeviceStatePlugin.dispatch` needs the WebView object captured at the native
  IPC entry, which only this patch's `originatingWebView` supplies.

Dropping the patch for these would retire two invariants and the stale-view
tests in `src-tauri/src/mobile.rs`. That is a security-model decision for the
owner, not an upgrade step.

## Licensing of this local patch set

Original upstream portions retain their existing licenses/notices: Apache-2.0
for Tao, and Apache-2.0 OR MIT for Tauri/runtime-wry/Wry. Original material added
for this project's physical-origin/lifecycle patch is GPL-2.0-or-later. The
patched package metadata uses an AND expression to record both sets of terms;
the untouched Cargo.toml.orig files remain provenance, not the patched metadata.
The original workspace licensing remains GPL-2.0-or-later.

Source: [SPDX conjunctive license expressions](https://spdx.github.io/spdx-spec/v2.3/SPDX-license-expressions/#d43-conjunctive-and-operator).
Tao's Apache-only upstream code already preceded this patch. Combined release
binaries including it require the compatible GPLv3-or-later distribution route,
not GPLv2-only; the source's or-later grant permits that route. Release notices,
license copies and corresponding source still need the final distribution gate.
See [Apache's GPL compatibility explanation](https://www.apache.org/licenses/GPL-compatibility.html).

## Required invariants

- First-party Rust continues to forbid unsafe. JNI ownership remains within the
  Android-only dependency boundary and must have explicit lifetime reasoning.
- Attach only to an opaque lease minted from actual native Activity registration.
  No ID/string/JSON reconstruction, fallback Activity selection, automatic
  Activity launch, polling, stale-reference reuse or forced UI opening.
- A physical Activity/WebView generation is different from a logical window ID.
  Destruction invalidates only the original generation; queued creation and IPC
  work retain and recheck their original generation before use.
- Carry native physical origin through both IPC paths, Rust command admission,
  worker queues and the mobile plugin call. Serialized input cannot supply origin.
- The per-Activity presentation adapter is immutable. Old work never acquires
  a replacement host. Native request binding, expiry and authentication checks
  remain the authority for actual approval.
- Build success is not attachment success. ROOT must run exact-commit Android
  compilation and real product close/relaunch, recreation and background tests.

Patch file inventory and final root verification are added when implementation
is frozen; this document currently grants no passing lifecycle criterion.

## Host Analyzer compatibility

The path-vendored crates are included in the same strict real Analyzer scan as
the application. Upstream synchronous menu/icon resource work is kept in private
synchronous callees of the original async commands, retaining lock spans and
native operation order. HTTP method matching borrows the method text; tracing
statements use feature-gated blocks. Native Xlib pointer types are explicit and
divergent branches are flattened without changing event dispatch. These changes
address concrete Linux/Windows diagnostics without disabling diagnostic classes
or excluding third-party paths. ROOT runs a fresh scan after changes.

Added for the analyzer pinned at Rust 1.100.0 (ADR 0050): in
`tauri-2.13.0/src/lib.rs` (first written for 2.11.5), `Manager::path` calls `State::inner` by path,
`State::inner(&self.state::<PathResolver<R>>())`, where upstream writes the
method call `self.state::<PathResolver<R>>().inner()`. It is the same function
on the same value, with the same lifetime. That analyzer reported E0599, "no
method `inner` on type `State<'_, PathResolver<R>>`, but an associated function
with a similar name exists", for this call alone on Linux and on Windows
(Quality run 43612913222), while rustc, Clippy and the tests accepted it. The
two neighbouring calls with a concrete type argument, `Env` and `Scopes`, were
not reported. The 1.97 analyzer did not report any of the three. Why the 1.100
analyzer rejects the method form was not established. With the path form the
whole-workspace scan ends with no error and no warning. Return to the upstream
line when a later pinned analyzer accepts it.

# Wry 0.58.2 Android API and analyzer compatibility patch

Upstream: crates.io `wry` 0.58.2, the version required by tauri-runtime-wry 2.13.0.
All original licensing files and source notices are retained. This dependency is
not relicensed as original project code. The local Cargo patch changes two Kotlin
source templates and three explicit Rust typing/cfg sites; generated application
files are not patched by hand.

1. Remove the unused WebSQL `settings.databaseEnabled = true` assignment. The
   application stores policy in Rust, not WebSQL. Android deprecated this API in
   API 35 and Chromium is removing its implementation.
   [WebSettings documentation](https://developer.android.com/reference/android/webkit/WebSettings#setDatabaseEnabled(boolean))
2. With the same callback temporarily disabled, dispatch the fallback Back action
   through `onBackPressedDispatcher.onBackPressed()` instead of deprecated Activity
   `onBackPressed()`. WebView-history navigation stays unchanged. A `finally`
   restores callback enablement if the downstream handler throws.
   [Dispatcher contract](https://developer.android.com/reference/androidx/activity/OnBackPressedDispatcher#onBackPressed())

3. Explicitly type the existing GTK WebView identifier as `String` and the map
   input as `NonNull<String>`, matching the generic GLib lookup. The pinned Rust Analyzer
   reported eight inference errors at this expression in CI 34288751131 although
   the actual compiler, Clippy and tests passed. The result annotation alone left
   one pointer-inference diagnostic in CI34289874403, so the closure input is also
   explicit. A standalone ROOT reproduction showed that method-call inference
   still fails for `NonNull::as_ref`, while fully qualified `NonNull::<String>::as_ref`
   and `String::clone` pass the real analyzer. The lookup now uses those exact
   calls; no cast, additional pointer dereference or ownership change is introduced.
4. Put the two existing Windows optional tracing macro calls inside blocks with
   the same `#[cfg(feature = "tracing")]`. Their availability and execution are
   unchanged. The pinned analyzer otherwise attempts to resolve those macros in
   the disabled feature branch and reports two errors in that same CI run.

No IPC authorization, media settings, navigation policy, logging contents or
user-visible copy changes. No warning suppression or analyzer exclusion is added.
The Kotlin changes address the actual `compileUniversalDebugKotlin` warnings-as-
errors in CI 34287120337; APK 34288751092 later built with all44Kotlin tests passing.
Real Android Back/navigation behavior still requires separate device checks.
The Rust compatibility changes require fresh Windows/Linux quality results.

Original template SHA-256 (before the initial compatibility patch, retained as history):

- `src/android/kotlin/RustWebView.kt`: `0c4e6e8bde658f0e2ac7563a0cc2c164d0d39af369998ddd7f5c8fd9745b4236`
- `src/android/kotlin/WryActivity.kt`: `07067830f2356858527ad8cf93d467246875c3bd15ee578af9ccacd534b83845`

Re-evaluate/remove this fork when a compatible upstream release contains both
fixes. Do not upgrade the engine's minor version merely to hide compiler output.

## Subsequent Android lifecycle patches

The larger exact-Activity/physical-origin changes added later are documented in
`../ANDROID_LIFECYCLE_PATCHES.md`; the original compatibility-only scope above
describes the earlier patch, not the current full tree.

The Android work queue keeps capacity8 and a nonblocking wake pipe. It now
preallocates storage and serializes short metadata operations, rather than
rejecting an otherwise available slot when a consumer's pop briefly holds the
mutex. This prevents a completed PathPlugin callback from racing the following
AppPlugin registration into an artificial admission failure. The lock never
waits for consumer capacity and covers no callbacks/JNI/registry locks/captured
destructors. Full/closed/poisoned queues and genuine wake errors still fail;
origin checks and rollback remain intact. ROOT native/host validation is separate
from this source-level explanation.

## 2026-12-06: re-applied onto 0.58.2

The base is now official Wry 0.58.2, alongside tauri-runtime-wry 2.13.0.
The earlier compatibility history and original template hashes above remain
historical evidence, not validation of this upgrade. No complete local hunk
was dropped: WebSQL removal, Back dispatch, GTK typing and both Windows tracing
blocks are still needed in this source. Upstream already removes completed eval
callbacks and handles missing Activity IDs in `get_webview`; those overlapping
fixes are retained once, with the stronger original-generation checks.

- Repositioned the Android-origin field/builder from a misplaced Windows trait
  hunk into Android's platform attributes. Repositioned creation fences and the
  origin-JNI match arm after upstream split `recv` from `handle_message`.
- Adapted the registry and bounded queue to `std::sync::LazyLock`/`OnceLock`;
  upstream no longer depends on `once_cell`. Kept capacity eight, nonblocking
  wakes, synchronous retirement, rollback and original bootstrap admission.
- Kept the new native lifecycle names `onFirstActivityCreateWry` and
  `onFirstActivityCreate`. Kotlin's `wryCreate`/`create` forwarding methods retain
  the existing bootstrap call order: Wry's endpoint before the Rust app thread.
- Kept upstream's per-WebView WebChromeClient creation, passing the original
  physical view to its new permission callbacks. Permission cells and custom
  protocol hosts now share the same exact registration as the existing handlers;
  callbacks from retired views cannot select a replacement by logical label.
- Adapted the asset-loader domain to upstream's nullable result. The retained
  `withAssetLoader` entry checks that same domain and physical registration;
  absence no longer substitutes `wry.assets`. Kept mapped-host routing, redirect
  and service-worker guards, and partial-response handling from upstream.
- Passed the physical view through both the new WebMessageListener IPC dispatch
  and the legacy JavaScript-interface dispatch. Kept upstream's sender URL
  calculation. The new history callback checks the original physical view too.
- Kept `loadDataWithBaseURL` while fencing the deferred HTML load, and kept eval
  callbacks on their original view. History queue operations propagate admission
  failure and tolerate disconnected response receivers like existing operations.
- Re-applied the Windows tracing scopes inside upstream's expanded unsafe bodies;
  retained upstream's long-path drop support and GTK behavior. Upstream added two
  more optional tracing calls in `src/webview2/mod.rs` (the invalid-IPC warning
  and the failed-eval error); the pinned analyzer reported both as unresolved
  macros, so each now sits in a block under the same `#[cfg(feature = "tracing")]`.
  The Linux analyzer reported the same for the new invalid-IPC warning in
  `src/webkitgtk/mod.rs`, which gets the same block.

ROOT must run formatting, Rust/Android builds, Clippy, Analyzer and lifecycle
checks. This port has only been reviewed as source; no device result is claimed.

Official 0.58.2 still sets `settings.databaseEnabled = true`
(`RustWebView.kt`) and still calls the deprecated `this@WryActivity.onBackPressed()`
(`WryActivity.kt`), and the Kotlin build treats both warnings as errors. Wry
also carries part of the Android lifecycle patch, so the override cannot be
dropped while that patch stays (`../ANDROID_LIFECYCLE_PATCHES.md`).

# Local patch: explicit cached-icon array length

Base: tauri-codegen **2.8.0**, the crates.io package selected by Cargo.lock.
Upstream copyright and the Apache-2.0/MIT license files are retained. This is
third-party code, excluded from the original GPL-2.0-or-later workspace members.
The project uses the upstream MIT option; this note does not relicense it.

Only `src/image.rs` differs from the imported package source. `CachedIcon`
retains the length of the exact raw/RGBA bytes already passed to `Cached`. Its
generated `include_bytes!` is assigned to `const BYTES: &[u8; N]` before the same
image constructor receives it. There is no byte substitution, extra allocation,
runtime I/O, unsafe, altered image dimensions or changed context/CSP/ACL logic.
Rustc checks that the real included file has exactly N bytes.

Import provenance is recorded in the upstream `Cargo.toml.orig` and
`.cargo_vcs_info.json`. The earlier archive checksum and import comparison
applied to the previous base, not to this release.

Reason: the pinned Rust Analyzer 1.97 builtin `include_bytes` expands to
`&[0u8; _]`; a slice-only expected type leaves that array length unconstrained.
This caused E0282 in an otherwise rustc-checked Tauri context. The explicit
expected array type supplies the missing length without disabling diagnostics
or excluding generated code from analysis.

Source: [pinned include_bytes expander](https://github.com/rust-lang/rust/blob/1.97.0/src/tools/rust-analyzer/crates/hir-expand/src/builtin/fn_macro.rs).

Keep this narrow patch until the selected upstream codegen/analyzer combination
no longer needs it. Then remove the path override and this vendor directory,
and rerun actual analyzer clean/error/warning controls plus Windows/Android
builds before declaring it obsolete. `Cargo.toml.orig`, upstream README and VCS
metadata document provenance; no registry cache file was modified.

## 2026-12-06: re-applied onto 2.8.0

Retained all five `src/image.rs` hunks. The byte length is still captured from
exactly the buffer passed to `Cached`, including the upstream selection of the
largest ICO entry. Static source review found no hunk-placement changes needed.
Builds and analyzer checks remain the root agent's responsibility.

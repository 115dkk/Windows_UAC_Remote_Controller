<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
# Tamarin connection and request-authorization contracts

Status: **passing in CI**. The `Protocol security (Tamarin)` job runs the full manifest on every pull request and on main; run 36164383369 (1.6.0, `ee48424`) reported `passed: true` for all 21 rows: the channel and lease lemmas, all nine request obligations with the four helpers, the three honest existentials discharged through checked stronger witnesses, and every broken-model control, including the PC-pin-omission counterexamples. The earlier state (the request model timing out at `187bdc0`) is history. What passes is the symbolic models under their stated assumptions, not implementation refinement: the three honest existentials are covered by conjunction elimination (`originalDirectlyVerified` stays false), and pairing enters the request model as the trusted `TrustedEnrollment` rule rather than as a proved property. Model authors do not run verification; ROOT owns execution, counterexample inspection and final evidence.

Tamarin was selected for this slice's mutable registration and one-shot state. This is not a universal ranking over Verifpal/ProVerif or a claim that a symbolic proof verifies the product. The intended tool version is the official [Tamarin 1.12 release](https://github.com/tamarin-prover/tamarin-prover/releases/tag/1.12.0); binary provenance/checksums are ROOT-owned.

CI pins both Tamarin1.12.0 and its supported Maude3.5.1 distribution by SHA-256,
including Maude's sibling prelude/modules. Automatic positive-lemma rows run in
their own bounded process with all registered helpers for that model. The
explicit checked-strengthening rows described below instead run three bounded
file-only checks with no assumed helpers (120 seconds each, 2GiB GHC heap).
All13 positive lemmas and all3 broken-model controls remain mandatory. A timeout,
heap/output limit, missing tool or incomplete result fails; limits never become
proof bounds. Partial summaries start/retain passed:false and logs are written
during execution. The request model's `heuristic: i` changes search ranking only,
as documented for stateful protocols; its effectiveness is not assumed.

### Same-invocation observational helpers

The request theory now includes exactly the retained `65664b8` candidate's two
`BuildingProduced` and six `ActiveRegistryProduced` action labels, followed by
four helper declarations before the original nine obligations. They observe
existing transitions; no premise, state conclusion, restriction, public message,
signature check or original formula changed. The candidate's normalized SHA-256
is `42b467b376c93d3e237021e420798a67549a1aedd17ccde6a001eb73c3d7385d`.
Erasing those eight labels and four declarations recovers original
`7af08df4610de1d2eeac1f441339df76d5949b9c58be994fc272798559002460`.
The source-retained `PROBE_ONLY` comments identify that exact candidate's origin,
not permission to treat an isolated result as a normal gate.

In declaration order the helpers are `enrolled_revision_unique`,
`building_precedes_open`, `request_opened_unique`, and
`active_registry_production_precedes_revocation`. All are required all-traces
verified results. The second and fourth use induction; each uses `[reuse]` only
after being reproved in the same invocation and same baseline/mutant context.
No proof body, source lemma, axiom or external proof is imported.

ROOT's retained isolated [lineage receipt](../../.superloopy/evidence/tamarin/lineage-65664b8-root-receipt.md)
records actual CI `34475391432` proving those four helpers and
`no_accept_after_revision_revoked` together. The other eight original request
obligations and both request canaries were unselected there. That result is not
a passing normal gate, nor a witness or implementation-refinement result. Fresh
normal integration verdicts remain required, with the main source bindings
retained; the isolated experiment's older identity binding was not copied.

The manifest keeps all 13 original positives and three canary rows. Helpers are
an additional bounded dictionary, not replacements or separate successful rows.
Every ordinary automatic request baseline/canary invocation selects all four helpers plus
its original target(s). Missing, wrong-kind, falsified or incomplete helper results,
warnings, bad process outcomes and input drift fail the entire row even when its
original target reports the desired verdict. Evidence records helper names,
original targets and the full selection separately. Search mode is chosen only
from original targets: honest/counterexample searches remain BFS despite their
universal helpers; universal positive searches remain DFS. Existing time, heap
and output budgets are unchanged. No full protocol or native security claim is
made by this integration.

The closed witness and attack-existence discharge profiles below use independent
inputs without helper declarations; their fresh checks are attributed separately
to the unchanged original obligations.

### Checked-strengthening discharge for three honest existentials

`manifest.json` explicitly selects `approval-conjunction-v1`,
`denial-be8-conjunction-v1` and `two-approver-observed-conjunction-v1` for the
existing approve, deny and two-approver non-vacuity
obligations. The original nine request formulas remain unchanged. Each approved
stronger formula retains every original conjunct and original binder identity,
adding existential variables and conjuncts; the added nested uniqueness
quantifiers are conditions on one witness, not new model restrictions. For the
same transition system, existence of that stronger witness implies the original
existential by conjunction elimination. It does not establish all honest flows.

The normal runner derives each checker input from the **current** theory's exact
non-lemma prefix, including every rule, restriction and observation action. All
lemma declarations are omitted from that independent input, so no `[reuse]` or
`[sources]` assumption is available. A distinct `checked_approval_witness`,
`checked_denial_witness` or `two_approvers_ordered_observed_witness` declaration
receives only the admitted proof-only
fixture. The denial template is the exact earlier `be8a31b` shape, not the later
variant with an additional DenialSigned uniqueness conjunct.
The two-approver template retains both eligible devices, both signatures and the
single accepted winner, then orders its concrete enrollment/capture/auth/sign
events and bounds only that witness's producer observations. Its retained proof
comes from ROOT's actual DFS run at b018f20; the normal gate rechecks the proof
file-only against current source and does not import that old result.

Every row freshly invokes the pinned prover file-only, with no `--prove` or
automatic completion: good must report the distinct stronger existential as
verified. Two nested real integrity controls replace only its entire proof body
with `by sorry` and `by contradiction`; each must exit successfully and report
the exact `analysis incomplete (N steps)` result. Timeout, warning, unknown
output, missing control, source/proof/tool/input drift or incomplete process
cleanup fails the row. These controls do not replace any of the three protocol
canaries. There are still exactly 16 original obligation rows.

Evidence retains raw stronger-name verdicts separately from the original
obligation's `existential-conjunction-elimination` coverage receipt. It never
fabricates a raw original-lemma verdict, and `originalDirectlyVerified` remains
false. All other safety and protocol-canary rows retain their
existing requirements. Default model/proof injection rejection is unchanged
outside the three closed profiles; existing experiment success is not imported as
normal proof authority. The new current-source-derived checks require fresh
ROOT validation before claiming normal-gate success.

Proof-only fixtures live in `security/tamarin/witnesses/`; they are untrusted
instructions to the checker, not assumed theorems. Diagnostic admission checks
the nested contexts and exact derived inputs while continuing to use
`eligibleAsProof:false`; a diagnostic cannot discharge an obligation.

### Checked attack-existence discharge for two request canaries

The original `missing-approval-signature` and `missing-replay-consumption` rows
remain mandatory all-traces/falsified obligations. Their closed profiles are
`signature-attack-existence-v1` and `replay-attack-existence-v1`. Each now requires
two fresh automatic checks of one fixed stronger attack predicate: its existence
in the exact registered mutant must be **verified**, and the same predicate over
the untouched current transition prefix must be **falsified - no trace found**.
Signature search uses BFS; replay search uses DFS. Each process retains the
120-second, 2GiB heap and 4MiB output limits. Both contexts must complete without
warnings, cancellation, uncertain cleanup or source/code/tool/input drift.

The signature predicate contains the exact negation of
`accepted_approval_requires_same_binding_auth`: an accepted approval and no
earlier same-binding authentication. The replay predicate instantiates both
device/revision/purpose tuples in `request_accepted_at_most_once` with the same
device/revision/approve and sets `i=a1`, `j=a2`; its `a1<a2` contradicts `i=j`.
Additional ordered enrollment/capture/signing and uniqueness conjuncts constrain
only the searched attack witness. They do not weaken either original universal
formula or restrict the model's rules.

The runner checks the exact original formula/binders, copies the **current**
non-lemma prefix byte-for-byte, and applies exactly the registered mutation only
for the mutant. Independent inputs contain one attack lemma and no helpers,
stored proofs, source assumptions or added restrictions. Raw existential verdicts
remain under their actual attack lemma names; a separate implication receipt
records coverage of the original canary. No raw original-universal verdict is
manufactured. The baseline no-trace result concerns this stronger predicate
only: it does **not** prove the original universal, whose positive row is still
required separately.

All16 original rows remain: 13 positives and three protocol canaries. The honest
witnesses' `sorry`/`contradiction` integrity controls are additionally mandatory;
they are not these baseline sensitivity checks. Isolated experiment success is
not imported into the normal gate. Diagnostic admission checks both contexts and
their exact bindings, but failed-canary-only results remain not applicable to
baseline diagnostics, and diagnostics are never proof evidence.

## What the models mean

Both models use an active Dolev-Yao attacker through ordinary `In`/`Out`. There is no assumed authenticated private channel, fairness restriction, uniqueness restriction, or restriction asserting the desired security properties. The sole `Equality` restriction implements the explicit equality/decryption/signature checks in the rules, following the [1.12 restriction semantics](https://github.com/tamarin-prover/tamarin-prover/blob/1.12.0/manual/src/007_property-specification.md#restrictions).

### PinnedTransport.spthy

Seven rules model a pinned authenticated-channel contract. `CreatePc` creates one PC key; repeated trusted phone enrollments under that PC reuse the **same PC key**. Every flight passes through the attacker. ClientHello supplies a fresh session nonce and ephemeral DH share, but no client certificate identity. The server transcript binds its PC key, that session context and both DH shares; it does **not** bind a phone public key, routing pair ID or separate PC selector before the client has supplied its certificate.

After checking the PC pin, server signature and Finished confirmation, the phone signs a role-separated client transcript containing the server transcript and its own public key. The PC checks the presented phone key against the selected enrolled pin at this client-proof stage, verifies that signature and client confirmation, then sends the key-confirmed ready message. Only after matching that confirmation does the phone release the encrypted application secret.

Routing selectors are public outside the cryptographic transcripts/KDF and authentication events. The attacker may relabel them and forward flights across different enrolled routes sharing a PC key. The model does not obtain stronger pair-ID/channel binding than the implementation supplies: the early phone authentication claim is that the pinned PC offered the same **server transcript**, not that the PC had already authenticated that phone. Full client-identity agreement is checked only at the PC's completed client-proof event.

The same four lemmas concern an executable honest exchange, early phone agreement on the pinned PC's server transcript, PC agreement on the pinned phone's full client transcript, and secrecy of the released application secret. Peer authentication is non-injective session/transcript agreement, not authentication of routing metadata, availability or user approval. Symbolic DH, signatures, encryption and hashing use standard [Tamarin message theories](https://github.com/tamarin-prover/tamarin-prover/blob/1.12.0/manual/src/004_cryptographic-messages.md).

This is **not exact TLS 1.3 wire modeling**: transcript encoding, HKDF/key schedules, record-layer AEAD/nonces, raw-public-key extensions, cipher-suite negotiation, malformed group elements, Rustls implementation and native callbacks are abstracted. No long-term/ephemeral key-reveal rule is supplied, so forward secrecy or post-compromise security is not claimed. Pins and private-key ownership are trusted initial enrollment premises, not facts proved merely by generating fresh symbolic keys.

### RequestAuthorization.spthy

Fifteen rules separate `CreatePc` from repeated trusted device enrollment, allowing multiple approvers under the **same PC**. Each device has one linear `RegistrySlot(device, pc, revision, 'active'/'retired')`, while its unchanged public purpose keys reside in persistent `EnrollmentKeys`. A request's `RequestSlot(request_id, pc, binding, 'building')` phase captures immutable per-device `Snapshot` facts containing the exact current revision and purpose keys. Publish changes that slot to `'pending'`. Every eligible device and both decision purposes must consume the same **global pending request slot**; there is no per-device replay guard. The phase alternatives here are notation only: every rule uses one exact quoted phase constant, never a free phase variable.

There is deliberately **no global `PcAvailable` owner token**. Enrollment requires the already-existing persistent HostContext instead. Registry changes and other requests may interleave between snapshot captures, so this model overapproximates the Rust owner's atomic collection/serialization and admits more adversarial schedules. Each capture still requires that device's linear active registration; capture remains impossible after publication because the request slot is no longer `'building'`. The existing serial full-registry enumerations remain possible, alongside nonempty subsets and additional interleavings. Neither atomic collection nor completeness of notification delivery is proved by this abstraction.

Removing the global token retains former traces while adding behavior. A completed proof of the same six all-traces request-safety lemmas would therefore not weaken their conclusions. The three exists-trace lemmas demonstrate non-vacuity of the enlarged model, not automatically the realizability of every witness in the real serialized owner. ROOT must inspect actual prover witnesses. That earlier token-removal step added no restriction, derived fact, assumed lemma, session bound or signature/authentication change. The separate immutable-provenance representation below preserves this already-enlarged model's traces.

#### Preparatory open: a separate conservative overapproximation

OpenActualRequest no longer consumes/reproduces an arbitrary active RegistrySlot.
It now permits preparatory binding/building-slot allocation even before an active
registration exists. It still requires the existing HostContext and the same fresh
request ID/nonce/content digest/expiry. No public RequestOpened event occurs there:
PublishRequest still needs a nonempty captured full Snapshot, and capture still
requires that device's exact active revision while the request is building. Neither
Capture, Publish, acceptance/current-registry checks nor any signature/auth rule
was changed by this step.

This is NOT removal of the real Rust eligibility precondition.
`crates/approval-core/src/lib.rs::open_from_privileged_host` still returns
NoEligibleDevices for an empty registry and atomically clones its complete eligible
map before returning the request. Open+Capture+Publish collectively abstract that
one operation; preparatory Open alone no longer has its exact nonempty precondition.
The model already permits interleaved/subset collection; those differences remain.

For every former execution, a modified Open step leaves the active token untouched
instead of consuming and reproducing it, with the identical resulting state. Thus
former traces remain admitted. A NEW completed proof of the same six all-traces
properties covers the former traces, but this is only conservative inclusion, not
trace equivalence or permission to reuse old verdicts. Earlier representation-only
bijection arguments below do not describe this semantic guard deletion.

The actual b622c36 depth12 diagnostic reached Open's unrelated second-premise
RegistrySlot goal and seven producer branches after signature knowledge; removing
that obligation motivates this isolated change, not a promised speedup. Capture
and Accept still have active-registry provenance and cycles. ROOT must obtain fresh
results for all13 normal obligations and all3 required controls, with all15 rules
and all9 request formulas retained. New existential or canary witnesses are not
automatically source-realizable: ROOT must separately inspect enrollment-before-
Open, full serial capture and unchanged-source correspondence using the ordinary
witness candidates below. No origin fact, assumption, bound or ranking change is
introduced by this step.

#### Immutable provenance without new trust assumptions

`EnrollmentKeys(pc, device, approval_key, denial_key)` is produced **only by the existing TrustedEnrollment rule**, from the same fresh keys already placed in PhoneKeys and public output. RegistrySlot retains revision/PC/device and its exact phase; capture, acceptance and same-key re-enrollment/replacement join the immutable keys when needed. The frozen Snapshot still carries the complete keys, revision and binding. This is not persistent membership: revocation still removes the active phase, and the surviving key fact cannot authorize an acceptance without that exact active revision and global pending request slot.

`RequestOrigin(request_id, pc, binding)` is produced **only by OpenActualRequest**, alongside the building request slot, with the same existing fresh request ID already in the binding. It is a redundant premise on capture, publication, both acceptance rules, cancellation and expiry. Every corresponding old Building/Pending/Snapshot already descends from that same open, and the additional fact is never consumed. It does not replace the request slot or Snapshot, publish binding data early, or allow capture after publication. UserAuthenticatesExactApproval and both signing rules remain unchanged and receive the same attacker-controlled public traffic; no origin predicate filters their inputs. The ID index and premise priorities are explained separately below.

The earlier immutable-provenance step's intended trace-equivalence is to the **current overapproximating model**, not a new implementation proof: after undoing the subsequent origin-index and phase encodings below, reattach the unique EnrollmentKeys tuple to each three-field current/retired fact to recover the former five-field state; erase the two original derived persistent fact kinds. Conversely, every old enrollment/open can produce those facts, and their new premises were already implied by the old reachable states. The original theory already keeps each fresh device's keys unchanged across revisions; splitting them out does not introduce key rotation or prove arbitrary same-device key replacement. All nine lemmas, action facts, public messages, signature checks and canary marker spans are retained. No sources/reuse axiom, assumed conclusion, trace restriction or device/session bound was added.

This representation aims to expose a short source for immutable keys and request bindings instead of reconstructing them through repeated mutable-state transitions. Persistent-fact guidance is in the [Tamarin 1.12 rule manual](https://github.com/tamarin-prover/tamarin-prover/blob/1.12.0/manual/src/005_protocol-specification-rules.md#linear-versus-persistent-facts). The equivalence argument is static; convergence and all positive/negative proof verdicts remain ROOT-owned validation, not results claimed by this edit.

#### One tag per linear state: an intended bijection

This representation-only step retains the already-overapproximating rules and traces. Its inverse on reachable states is:

| New linear fact | Previous linear fact |
| --- | --- |
| `RegistrySlot(device, pc, revision, 'active')` | `CurrentRegistry(pc, device, revision)` |
| `RegistrySlot(device, pc, revision, 'retired')` | `RetiredRegistry(pc, device, revision)` |
| `RequestSlot(request_id, pc, binding, 'building')` | `Building(pc, binding)` |
| `RequestSlot(request_id, pc, binding, 'pending')` | `Pending(pc, binding)` |

The added request first argument is redundant: it is uniquely the existing fifth component of the binding created by OpenActualRequest, not a second identifier or an attacker-supplied equality assumption. Open uses its existing `Fr(~request_id)`; every later consumer binds `request_id` from that same linear slot. Capture carries the identical slot, publication changes only its phase, and accept/cancel/expire consume its pending phase. Undoing the representation erases that redundant first argument; conversely it can be recovered from each old reachable binding. That phase-only step left `RequestOrigin`, `EnrollmentKeys` and the FULL `Snapshot` unchanged; the later origin-index step below preserves their existing provenance.

The registry first term is the existing device, not the revision. Initial enrollment creates the fresh device; re-enrollment/replacement preserve that device while using their existing fresh revision in the third term. Reads/captures/acceptance consume and reproduce that exact active slot. Revocation changes only active to retired; re-enrollment consumes the old retired slot and creates a new fresh revision. That phase-only step added no freshness source, restriction, lemma/induction/priority annotation, trust check or phone-input filter. All15 rules and all9 original lemma headers/formulas remain; the later observational helper insertion is described above.

The [Tamarin1.12 injective-fact detection](https://github.com/tamarin-prover/tamarin-prover/blob/1.12.0/manual/src/011_advanced-features.md#reasoning-about-exclusivity-facts-symbols-with-injective-instances) can derive exclusivity from the existing fresh-or-same-tag-consumed first term. This is a prover-derived optimization to expose, not an asserted uniqueness invariant or a promise of convergence. Uniqueness of a live slot is not itself a one-accept theorem: the replay mutant still consumes and restores that same global pending slot and must admit the real two-accept attack. ROOT must check inverse-erasure rule equivalence, unchanged lemmas and all ordinary positive/negative verdicts; no execution/result is claimed by this representation edit.

#### Indexed request origin only; revision-origin experiment withdrawn

`RequestOrigin(request_id, pc, binding)` now exposes the slot-ID join explicitly. Its sole producer still uses OpenActualRequest's existing `~request_id`, identical to RequestSlot's first term and the fifth binding component. Every already-existing RequestOrigin premise uses the same `request_id` variable as its RequestSlot. No new origin premise was added to phone authentication, signing or public-input rules.

The redundant `RevisionOrigin(revision, pc, device)` experiment has been removed: all three producer outputs and seven consumer premises, including their priority hints, are gone. The exact active/retired RegistrySlot checks remain. That rollback added no helper, rule, bound or abstraction in place of this metadata; full Snapshot and EnrollmentKeys, original slot phases and global pending consumption remain unchanged. The separately described observational helpers do not restore any RevisionOrigin premise.

This rollback follows actual unsuccessful evidence, not a newly successful proof. ROOT reported that normal source `0c6e7ae` timed out on all nine request baselines and both request controls, including the authentication lemma that had previously completed. Its retained [diagnostic log](../../.superloopy/evidence/tamarin/0c6e7ae/diagnostic/DIAGNOSTIC_ONLY-tBDE4M/diagnostic.log) is58,239bytes and reports the selected honest lemma as **analysis incomplete (251 steps), 53.62s**; the earlier ROOT-observed diagnostic was15steps/about4s. OpenActualRequest/CaptureEligibleDevice case1/2/3 branching is visible, with three revision-origin creator alternatives. This motivates removing our redundant experiment, not a causal performance guarantee or a claim that the remaining model now converges.

The six existing RequestOrigin **input premises** retain `[+]`; its sole output and all other facts remain unannotated. The [pinned fact-annotation manual](https://github.com/tamarin-prover/tamarin-prover/blob/1.12.0/manual/src/011_advanced-features.md#sec:fact-annotations) defines the retained hint as local heuristic priority, not a unification change. That origin-index/rollback step introduced no `no_precomp`, theorem/assumption, trace restriction, bound, rule action or phone-input condition.

Erasing just RevisionOrigin facts and their seven annotations from `0c6e7ae` yields the intended current rules. On reachable states every registry slot already descends from the existing fresh-creation rules, so the removed provenance premise was redundant; no exact membership check was removed. The indexed RequestOrigin still joins the same request ID already fixed by its binding. Removing its ID argument and six annotations separately would recover the preceding request-origin representation. These are static correspondences for the **current overapproximating model**, not an implementation proof. ROOT must compare the precise erasure and unchanged all15 rules/all9 lemma headers/formulas, public messages, actions, FULL Snapshot, EnrollmentKeys and signing domains. Manifest/canary text remains untouched: the replay mutant restores the same global pending RequestSlot and must expose the real two-accept attack. Fresh normal verdicts are still required.

Accepting, cancelling or expiring consumes the global pending request slot. Revoking retires the current per-device registration; re-enrollment/replacement uses a fresh revision token, including when keys are unchanged. A new member or new revision cannot adopt a published request's older frozen eligibility. The at-most-once lemma quantifies **different devices, revisions and purposes**; a separate honest trace has two distinct eligible devices sign the same published request before one acceptance.

The complete public binding contains PC identity, PC epoch, Windows session ID, logon LUID, request ID, nonce, content digest and expiry token. The signed statement additionally carries device, protocol version, purpose and its separate approve/deny domain. **Bindings/nonces and signed decisions are public attacker-controlled traffic.** Approval requires a prior exact-binding trusted native authentication ticket consumed by its signer; denial uses its distinct key/domain without an approval-auth event.

Revision freshness abstracts the real allocator's no-reuse behavior, not u64 arithmetic or durable high-water recovery. Expiry is an explicit transition consuming Pending: no proof is claimed about real-time duration, timer scheduling, suspend or clock correction. Multiple devices per PC, independent PCs and arbitrarily many requests are allowed; each modeled PC has one fixed initial epoch/session/logon context. Numeric device/request capacity limits are not modeled. Actual same-PC session changes, fan-out transport, epoch restart, storage rollback, process crashes and restoration require separate tests/models. Freshness and linearity are operational facts, not a global restriction forcing each acceptance to be unique.

`UserAuthenticated` is the trusted native per-use authentication boundary being assumed, not a proof of Android CryptoObject/KeyInfo/attestation correctness. `TrustedEnrollment` likewise assumes the real owner-approved QR/attestation/PC receipt procedure, which remains separate unfinished native work. These premises match the intact-OS trust boundary; the excluded already-compromised SYSTEM/kernel case is not introduced as a blocker.

## Model-to-code mapping

### Alpha39 source binding review (2026-09-20)

ROOT reviewed the four changed bound files over2926af0 before rebinding hashes.
`peer_runtime.rs` changes only the display-only management connected predicate
to require actual Ready and a drained initial clock exchange. It does not alter
peer admission, signed messages or request authorization. `peer_runtime/prompt.rs`
adds an observation-only delivery-failure query and its tests. `inbox.rs` and
`notification-policy/lifecycle.rs` retain authenticated PC terminal classifications
instead of coalescing them into generic completion; suppression, immutable
binding, deadlines, replay and withdrawal transitions are unchanged. History
effects are explicitly outside the symbolic authorization model. No theorem,
rule, canary, proof budget or expected verdict is changed. All current-source
normal proof rows must still run in CI; this static alignment is not a proof of
physical boot, native notification behavior or history persistence.

### 1.5.3 source binding review (2026-09-24)

`peer_runtime.rs` adds one per-connection slot for an address query that
arrived while the gateway owner was still discovering, calls the routing-hint
module to answer it once the owner settles (within six seconds of its arrival
and its own frame lifetime), and retries a failed embedded relay listener start
after one second instead of five. The answer is the same signed, nonce-bound
address advertisement as before, produced by the same code after the same
query, peer and key checks. Peer admission, prompt events, decisions, request
authorization and lease renewal are unchanged. No theorem, rule, canary, proof
budget or expected verdict is changed.

### Listener diagnostic source binding review (2026-09-26)

`peer_runtime.rs` retains embedded listener bind failures and caches a read-only
Windows TCP owner lookup for five seconds. A separate local management query
returns only the port, PID and sanitized image basename (or a reservation
classification); fault changes also enter the existing diagnostic log. Recovery,
external mode and shutdown clear it. The Windows embedded socket now requires
exclusive address use so a loopback listener cannot coexist with its wildcard
bind. No peer protocol message, admission, signing, prompt decision or authority
changes. The local diagnostic is outside the symbolic authorization model. No
theorem, rule, canary, proof budget or expected verdict changes; CI must still
run the current-source proofs.

### LAN announcement source binding review (2026-10-01)

`peer_runtime.rs` gains one field holding the DNS-SD announcement owner
(`peer_runtime/lan_announce.rs`, ADR 0043), one call at the end of
`poll_embedded_relay`, and a drop of the announcement in `withdraw_relay` and on
close. The announcement registers an unsigned local-network name for the
embedded relay's private IPv4 endpoint and records a refusal in the existing
diagnostic log. It sends nothing to a peer and reads nothing from one. Peer
admission, signed messages, address advertisements, prompt events, decisions,
request authorization and lease renewal are unchanged. A phone treats an
address it discovers this way like any stored candidate: it still needs the
same rendezvous and pinned TLS before anything else happens, so discovery is
outside the symbolic authorization model. No theorem, rule, canary, proof
budget or expected verdict changes; CI must still run the current-source proofs.

### Watcher health source binding review (2026-10-03)

`peer_runtime.rs` gains one field holding the watcher's observed health
(starting, running, or unavailable with a coarse reason, ADR 0044), a setter the
service worker calls from its watcher start and lifecycle events, and one arm
answering the new local management query `QueryWatcher` with that value. The
query is admitted by the same read-only rule as `QueryListener` and travels only
over the local management pipe. Nothing is sent to or read from a peer. Peer
admission, signed messages, address advertisements, prompt events, decisions,
request authorization and lease renewal are unchanged, and the value never
gates any of them. No theorem, rule, canary, proof budget or expected verdict
changes; CI must still run the current-source proofs.

### Parked prompt notice source binding review (2026-11-15)

`watch.rs` detects a visible parked `consent.exe` window while the input desktop
is not Winlogon, and `peer_runtime.rs` sends the resulting bounded count only to
protocol-v3 peers. The notice is unsigned for authorization purposes: its PC
signature establishes origin only. It carries no request binding and cannot
approve or deny. It is outside the modelled request and lease protocol. ALPN v3
selects only whether this notice may be sent; v1 and v2 behavior remains
compatible. No theorem, rule, canary or expected verdict changed.

### Parked prompt census enumeration binding review (2026-11-19)

`watch.rs` now collects only windows of the parked-prompt class when it counts
parked prompts on the user's desktop, instead of enumerating every top-level
window under the 128-window limit that suits the Winlogon desktop. A user's
desktop held 447 windows on the PC where the census was found failing, so the
count stayed 0 and no notice was sent. The change touches only how the bounded
count is obtained. The Winlogon census, its limit, the helper messages, the
notice and every request, decision and lease path are unchanged. No theorem,
rule, canary or expected verdict changed.

### Failure-handling source binding review (2026-11-20)

`peer_runtime.rs` and `watch.rs` changed for ADR 0052 and ADR 0054. In
`peer_runtime.rs`, "this peer's connection ended" is now tested apart from
"the registry, keys, revision or boot epoch no longer match this peer": the
first retires that peer and the session continues, the second still ends the
session. A verified decision is handed to the platform only while its sender is
still connected, tested once more immediately before the hand-over; otherwise
the consumed request is settled as failed and nothing is applied. A pairing
that cannot proceed ends as a failed ceremony, and a device committed to the
registry is revoked again unless its acceptance was delivered. The session also
writes the embedded relay's counters to public diagnostics. In `watch.rs` the
helper skips a census cycle, instead of exiting, when the input desktop cannot
be opened or named or a window disappears mid-census; it never publishes or
keeps a prompt it could not verify, every check before a button press is
unchanged, and an outcome it could not observe is reported as still present,
not as gone.

None of this changes a message, a signature domain, peer admission, the
decision checks, request authorization or lease renewal. The changes only
decide which failures end a peer, a ceremony or a helper cycle, and they make
application strictly rarer (one more refusal condition), never more frequent.
Pairing remains the trusted `TrustedEnrollment` premise; its new
commitment-and-reveal exchange (ADR 0053) is in no bound file and is not
modelled. No theorem, rule, canary, proof budget or expected verdict changed.

### Audit #33 source binding review (2026-11-20)

`peer_runtime.rs` and `watch.rs` changed while the findings of audit issue #33
were resolved, and `watch_transition.rs` is a new bound file.

`watch.rs` and `watch_transition.rs`. The decision of what the watch helper
publishes moved out of `watch.rs` into the pure state machine in
`watch_transition.rs`: whether an observed prompt is the tracked one, whether
its content changed, when a new sequence number is allocated, when a prompt is
withdrawn and with which reason, when a heartbeat or a parked count is sent,
and the settle gate after a content change. `watch.rs` gathers observations and
writes what the transition returns, and it commits the returned state only
after the write succeeded. That is why the new file is bound: a change to the
publication rules now lands there. The native identity capture, the checks
before a button press, the apply path and the outcome observation in `watch.rs`
are byte-identical to the previous revision. A cross-model review compared the
old loop with the transition case by case (sequence allocation at publish,
every Gone reason including a reused window handle with another process, the
settle gate, desktop faults, withdrawal before the parked census, an oversized
frame, heartbeat timing, a failed write) and found the message sequence
unchanged.

`peer_runtime.rs`, by commit:

- Peer worker exit causes (`PeerExitCause`) are classified where a worker is
  reaped and counted; only a thread panic marks cleanup as failed, and a peer's
  failure still does not end the session. The counts are written to public
  diagnostics from the session poll, not from `Drop`.
- The pairing `Commit` action carries the relay, route, verified material and
  the original acceptance fields together. Enrollment is still reported only
  when acceptance drained, the rollback paths are unchanged, and an
  original-material error fails at the same point as before.
- The embedded relay worker's exit result and a management-pipe creation
  failure are written to public diagnostics; the session continues.
- The four places that enqueue a peer response and update the ledger call one
  function, `enqueue_peer_response`. The checks before each enqueue (liveness,
  capacity, deadline, `check_peer`, signature) and the state updates after a
  successful send stay at the call sites in the same order.
- `revalidate_peers` reads the registry checkpoint and the transport keys of
  the connected peers once per pass, after one service-identity check, instead
  of once per peer. Every condition that retired a peer or ended the session
  before does so now with the same result. `binding` and `check_peer`, which
  the decision path uses, are unchanged and still read fresh values; the
  existing test that a decision expiring during peer validation is rejected
  without consuming its authorization passes unmodified.
- The network configuration (relay, gateway, dialer, LAN announcement, pending
  replacement) moved into the private module `peer_runtime/network.rs`. The
  session keeps peer retirement and ceremony rejection and performs them at the
  same two points of a withdrawal. The seven conditions that decide whether an
  address is reported, signed, offered in an invitation or announced keep their
  different conditions; none was merged. The only bound hunk at a ceremony
  start is the invitation's address list, which now comes from that module's
  observation with the same condition as before.

Compared function by function with the previously bound revision, `dispatch`,
`check_peer`, `peer_live`, `current_registry_checkpoint` and
`signed_event_bytes` are textually identical, and `binding` gained a comment
only. `respond_clock`, `queue_signed_event` and `queue_signed_notice` changed
only in that their final enqueue goes through `enqueue_peer_response`;
`process_enrollment` changed only in consuming the `Commit` bundle;
`reap_finished` and `attach_carrier` changed only for the exit causes. Decision
verification, authorization consumption, the liveness check immediately before
the hand-over to Windows and the hand-over itself are in `dispatch` and
`peer_runtime/prompt.rs`, which did not change.

None of this changes a message, a signature domain, peer admission, the
decision checks, request authorization or lease renewal. No theorem, rule,
canary, proof budget or expected verdict changed.

| Model operation | Existing implementation boundary |
| --- | --- |
| Exact peer pin and role-bound transcript verification | `crates/secure-channel/src/config.rs`: `PinnedPeer::check_key`, `check_signature`; `src/identity.rs`: `CertificateVerifyInput`, `BoundSigningKey::sign` |
| Handshake/key confirmation and readiness gating | `crates/secure-channel/src/channel.rs`: `feed_tls`, `tick`, readiness handling; this model abstracts Rustls TLS details |
| Bounded/cancellable native socket ownership | `crates/framed-transport/src/socket.rs`: `SocketDriver`; deadlines, guard polling, partial IO and resource bounds are **not** established by the symbolic model |
| Native transport key callbacks | `crates/android-bindings/src/transport.rs`: opaque transport binding/CertificateVerify; `crates/windows-identity/src/lib.rs`: protected PC identity signing; native ownership is outside this proof |
| Full canonical statement and separate signature domains | `crates/approval-protocol/src/lib.rs`: `RequestBinding`, `UnsignedDecision::signing_bytes`, `SignedDecision::from_wire`/`verify` |
| Per-device registry revisions, frozen multi-device eligibility and global Pending | `crates/approval-core/src/lib.rs`: privileged enroll/replace/revoke; `open_from_privileged_host` rejects an empty registry and atomically clones complete eligibility. Model Open+Capture+Publish collectively overapproximate it with permissive preparatory Open and interleaved/subset capture; `submit_decision` consumes the single request regardless of winning device; cancel/expire |
| Persisted allocator history | `crates/approval-core/src/registry_checkpoint.rs` and `crates/windows-service-host/src/trust_registry.rs`; symbolic fresh revisions do not prove these codecs/filesystem commits |
| PC-origin original binding, content digest, issuance and expiry | `crates/service-protocol/src/message.rs`; this request model does not prove PC-event encoding/signature checking or clock correlation |
| Exact-binding per-use phone approval plan | `crates/android-controller/src/approval.rs` and native auth owner; `ApprovalTicket` abstracts this trusted boundary, not Android execution |

Tuple constructors and cryptography are symbolic; byte-width bounds, Unicode, strict DER/P-256 parsing, signature malleability, constant-time behavior, memory/resource safety, pairing UX, availability/DoS, notification/history effects and actual Windows application of a decision are not proved. The two models do not automatically constitute a composed end-to-end implementation proof.

### Expired parked prompt source binding review (2026-12-01)

ADR 0055 changed `watch.rs`, `watch_transition.rs` and `peer_runtime.rs`.

In `watch.rs` the parked census now returns, for each parked `consent.exe`
window, its handle, owning process ID and process creation time, and the helper
remembers when it first counted each window. When the service has sent the
`DenyAfterDeadline` policy and every parked window of one process has been
counted for 120 seconds, the helper reopens the input desktop, skips the
process if that desktop is Winlogon, revalidates image, session, architecture,
creation time and liveness on a handle opened with terminate rights, and calls
`TerminateProcess` with `ERROR_CANCELLED`. It reports success only after the
process has exited, and tries each process once. A helper that has not received
a policy keeps parked prompts, as before.

`watch_transition.rs` passes two new helper messages, `ParkedExpired` and
`ParkedCloseFailed`, through unchanged. The parked count, its deduplication,
the tracked secure-desktop target, settling and heartbeat are unchanged.

`peer_runtime.rs` ignores the two matching watch events (the service runtime
journals them as `expired` rows and a public diagnostic) and answers two local
management requests: `QueryParkedPrompts`, admitted like `QueryExternal`, and
`SetParkedPrompts`, admitted only from the elevated CLI like
`SetExternalAccess`. Neither travels to or from a peer.

A parked prompt was never a request. It has no binding, decision or lease, and
ending it can only deny the elevation. The Winlogon census, apply, request
authorization, phone decisions, the parked notice and lease renewal are
unchanged. No theorem, rule, canary or expected verdict changed; CI must still
run the current-source proofs.

### Parked prompt unfold source binding review (2026-12-06)

ADR 0056 changed `watch.rs` and `watch_transition.rs`.

In `watch.rs`, under the `DenyAfterDeadline` policy, the helper posts
consent.exe's own restore command (`WM_SYSCOMMAND` with `SC_RESTORE`) once to
each parked window it newly counts. It does so on a worker thread assigned to
the user's input desktop, after rechecking the window's exact class, its owning
thread and process, and that process's image, architecture, session, creation
time and liveness on a handle opened with query and synchronize rights only. A
window it posted to is not counted as parked in that cycle. A window still
counted at a later census is reported once and is then counted, notified and
denied at the deadline as before. Under `KeepWaiting`, or before a policy
arrives, nothing new happens.

`watch_transition.rs` passes two new helper messages, `ParkedUnfolded` and
`ParkedUnfoldFailed`, through unchanged; the service records them only as
public diagnostics. The parked count, its deduplication, the tracked
secure-desktop target, settling and heartbeat are unchanged.

The restore command approves nothing. It lets consent.exe show its prompt on
the secure desktop, where the existing Winlogon census, request binding, phone
decision and lease apply unchanged. No theorem, rule, canary or expected
verdict changed; CI must still run the current-source proofs.

### Ordinary serial witness candidates for ROOT review

These are candidate rule sequences, **not executed/proved traces**. They require no interleaving that the actual exclusive PC owner forbids. `Capture(d)` means `CaptureEligibleDevice` for that current device; `Auth(d)`/`Sign(d)` mean the exact-binding authentication/signing rules. The binding and signatures are public after their Out rules, so the attacker can relay or replay them.

| Witness | Serial rule sequence |
| --- | --- |
| `honest_approve_trace` | CreatePc; TrustedEnrollment(d1); OpenActualRequest; Capture(d1); PublishRequest; Auth(d1); Sign(d1); AcceptApproval(d1) |
| `honest_deny_without_approval_auth_trace` | Same prefix through PublishRequest; SignDenialWithoutApprovalAuthentication(d1); AcceptDenial(d1), without an Auth event |
| `honest_two_approvers_single_winner_trace` | CreatePc; TrustedEnrollment(d1); TrustedEnrollment(d2), d1 != d2; OpenActualRequest; Capture(d1); Capture(d2); PublishRequest; Auth/Sign(d1); Auth/Sign(d2); AcceptApproval(d1). The ordinary global Pending is consumed; the second device cannot also accept. |
| Missing-signature canary | First sequence through PublishRequest; attacker injects the public binding plus an arbitrary forged approval signature; mutated AcceptApproval, with no Auth/Sign rule. |
| Retained-Pending canary | Honest approval sequence through its first AcceptApproval; attacker replays that already-public same decision; mutated AcceptApproval executes again because it restored the same global Pending. |

The unchanged PC-pin canary likewise needs only a serial phone session: CreatePc; TrustedEnrollment; PhoneStarts; attacker forges its own server-key/DH/confirmation flight; mutated PhoneChecksPinSignatureAndConfirmation; attacker supplies the matching ready confirmation; PhoneReleasesEncryptedApplicationSecret; attacker decrypts with the known forged-session key. Actual positive/counterexample verdicts and witness correspondence remain ROOT-owned gates.

## Lemmas and required ROOT verdicts

| Model | Lemma | Kind | Expected default verdict |
| --- | --- | --- | --- |
| PinnedTransport | `honest_channel_trace` | exists-trace | verified: an honest trace exists |
| PinnedTransport | `phone_pins_authenticated_pc` | all-traces | verified: an honest pinned PC offered the same server transcript, without an early client-identity claim |
| PinnedTransport | `pc_pins_authenticated_phone` | all-traces | verified: full client transcript including the pinned phone key |
| PinnedTransport | `application_secret_confidential` | all-traces | verified |
| RequestAuthorization | `honest_approve_trace` | exists-trace | verified |
| RequestAuthorization | `honest_deny_without_approval_auth_trace` | exists-trace | verified, with no same-binding approval-auth event |
| RequestAuthorization | `honest_two_approvers_single_winner_trace` | exists-trace | verified, two distinct captured devices sign the same publication and only one accepts |
| RequestAuthorization | `accepted_approval_requires_same_binding_auth` | all-traces | verified |
| RequestAuthorization | `accepted_decision_matches_opened_request` | all-traces | verified |
| RequestAuthorization | `request_accepted_at_most_once` | all-traces | verified across different devices, revisions and purposes |
| RequestAuthorization | `no_accept_after_revision_revoked` | all-traces | verified |
| RequestAuthorization | `no_accept_after_request_cancelled` | all-traces | verified |
| RequestAuthorization | `no_accept_after_request_expired` | all-traces | verified |

ROOT commands from repository root:

The canonical gate is `node tools/protocol-security.mjs`; it performs the closed
discharge routing and every required control. The raw commands below instead
attempt all formulas directly and do not implement that evidence accounting.

```text
tamarin-prover security/tamarin/PinnedTransport.spthy --quit-on-warning --prove
tamarin-prover security/tamarin/RequestAuthorization.spthy --quit-on-warning --prove
```

Use the exact selected 1.12 executable and ROOT's bounded process/CI timeout. The documented CLI supports `--prove=lemma_name`; `--quit-on-warning` prevents ignoring model well-formedness warnings. See the [1.12 command-line manual](https://github.com/tamarin-prover/tamarin-prover/blob/1.12.0/manual/src/003_example.md#running-tamarin-on-the-command-line).

ROOT must require every listed obligation's completed proof evidence, not just process exit zero or a log substring from another model. A parse error, warning, timeout, unfinished positive proof or missing obligation is not success. Preserve exact source/artifact identity and prover output. Automatic normal invocations select each original lemma separately together with every registered helper for that model; the two explicit independent discharge rows follow the stricter good-plus-integrity-controls scheme above. No assumed source lemmas or proof bodies are added to the production theories.

### Failure diagnostics are not proof evidence

The CI-only diagnostic helper is separate from the normal runner and its
artifacts. It admits a completed, failed normal result only after checking the
full planned run set and its current manifest/model/source bindings. It selects
at most one failed request baseline's original target, never helper zero or a
replacement acceptance criterion. Admission compares helper/target/full
selections and exact helper-aware normal arguments while retaining all16 rows.

The depth12 / heuristic `i` / stop-on-trace `NONE` invocation is limited to60seconds
and4MiB combined stdout/stderr. Without an output-file flag, Tamarin prints its
analyzed theory and proof-method skeleton into that bounded log. Cut leaves are
unproved; this is not a full dump of unresolved constraint systems or an actual
honest/attack witness. A timeout can still leave only partial output. Metadata is
always `eligibleAsProof:false`, even for an unexpectedly completed diagnostic.
Its single bounded invocation also selects the registered helpers; none of its
results are parsed as normal proof or reused by a later normal invocation.
The helper never rewrites a normal summary/model, reruns with increasing bounds,
or supplies its generated text as a production proof. The normal failed step
keeps CI red. The [pinned batch implementation](https://github.com/tamarin-prover/tamarin-prover/blob/1.12.0/src/Main/Mode/Batch.hs)
and [proof-depth implementation](https://github.com/tamarin-prover/tamarin-prover/blob/1.12.0/lib/theory/src/Theory/Proof.hs)
define this output and cutoff behavior.

## Required negative controls: exact single-fragment mutations

Make each mutant as a separate generated copy of the **current secure source** under ROOT's artifact directory. Do not edit the committed production models. Require exactly one occurrence of the complete OLD fragment/marker span, replace that one span, require the old span absent, and compare against that exact single-edit result. The replacement text need not be globally unique: `RequestSlot(request_id, pc, binding, 'pending')` already legitimately appears elsewhere. Match complete old fragments, not marker-name prefixes shared with a `_DISABLED` marker. Apply only one mutation per mutant; keep all other bytes/rules/restrictions/lemmas unchanged and record both source hashes and the diff.

### PC pin omission

In `PinnedTransport.spthy`, replace exactly:

```text
Eq(presented_pc_key, pinned_pc_key), // CANARY_PC_PIN
```

with:

```text
Eq(presented_pc_key, presented_pc_key), // CANARY_PC_PIN_DISABLED
```

Run the generated `PinnedTransport.no-pc-pin.spthy`:

```text
tamarin-prover PinnedTransport.no-pc-pin.spthy --quit-on-warning --prove=phone_pins_authenticated_pc --prove=application_secret_confidential
```

Both selected lemmas must be **falsified with a counterexample**, not merely fail to finish. Expected attack: substitute an attacker-owned PC signing key and DH share, sign/confirm the forged transcript, produce the ready confirmation using the attacker-known DH key, then learn the encrypted application secret. The remaining signature/Finished checks still execute; an already-authenticated channel was never assumed.

### Approval signature-check omission

In `RequestAuthorization.spthy`, replace exactly:

```text
Eq(verify(signature, approval_message, approval_key), true), // CANARY_APPROVAL_SIGNATURE
```

with:

```text
Eq('unchecked-signature', 'unchecked-signature'), // CANARY_APPROVAL_SIGNATURE_DISABLED
```

The normal row retains `accepted_approval_requires_same_binding_auth` as its
original obligation. Its independent `attack_approval_without_auth` predicate
must verify over the mutant and produce the exact no-trace result over the
untouched prefix, as described above. The attack observes the public opened
binding and injects a forged approval/signature without matching authentication.
No secret nonce or encrypted channel is needed; no helper is assumed or imported.

### Consumed-Pending replay-guard omission

In `RequestAuthorization.spthy`, replace exactly the comment:

```text
// CANARY_REPLAY_GUARD
```

with:

```text
, RequestSlot(request_id, pc, binding, 'pending')
```

The normal row retains the cross-device `request_accepted_at_most_once`
obligation. Its independent `attack_replay_single_approval` predicate must verify
over the mutant and produce the exact no-trace result over the untouched prefix.
It obtains one genuine request-bound approval and replays that same public
decision after the first acceptance. Signature verification remains enabled.
The mutation restores the same global pending RequestSlot, including its consumed
`request_id`; it creates no per-device slot or fake violation event and does not
change the original cross-device formula.

The canaries test the model/runner's sensitivity to the specified missing mechanisms. They are not vulnerabilities asserted in the secure product. If ROOT's real prover cannot produce the required positive and negative verdicts, keep this work unverified and inspect the model/trace rather than weakening the lemmas or silently skipping a control.

### Prompt result comment binding review (2026-09-26)

`peer_runtime.rs` gains one comment above the `ApplyOutcome` mapping pointing to
ADR 0040; no code changes. No theorem, rule, canary, proof budget or expected
verdict changes; CI must still run the current-source proofs.

### Router forward origin binding review (2026-10-05)

`peer_runtime.rs` gains the recorded router-forward LAN address and its retry
time on the service session, takes them from the stored setting at startup,
calls the adoption step after each gateway poll, and records the current LAN
IPv4 when the local management pipe saves the external access mode (ADR 0046).
The address is local configuration shown to this PC's own app. Nothing reaches
or comes from a peer, and admission, signed messages, advertisements, decisions
and request authorization are unchanged, so no theorem, rule, canary or expected
verdict changes. Rebinding approved by the user.

### P-256 library upgrade binding review (2026-10-25)

p256 moves from 0.13.2 to 0.14.0 (ecdsa 0.17.0, elliptic-curve 0.14.2) so that
crypto-bigint leaves 0.5.5, which RUSTSEC-2026-0387 reports as not
constant-time. Two bound files change only where the library renamed its API.
`approval-protocol/src/lib.rs` compresses the decision key with
`to_sec1_point(true)` in place of `to_encoded_point(true)`, which yields the same
SEC1 bytes. It and `service-protocol/src/message.rs` call `normalize_s()`, which
now always returns the low-S form, in place of `normalize_s().unwrap_or(sig)`,
which did the same. p256 0.14 still sets `NORMALIZE_S = false`, so verification
keeps accepting high-S signatures from Android Keystore, and the strict-DER
round trip in `from_der` is untouched. Wire bytes, the frozen vectors,
admission, signed messages, decisions and request authorization are unchanged,
so no theorem, rule, canary or expected verdict changes. Strict DER parsing,
signature malleability and constant-time behaviour stay outside the models, as
stated above. Rebinding approved by the user on 2026-10-25.

## HardwareKeyEvidence.spthy (added 2026-11-14, ADR 0049)

This fourth model answers one question: what can the PC conclude from Android
key attestation if it trusts nothing the phone's operating system says, and
does the answer depend on the boot state the phone reports. It was written
when the verifier stopped refusing unlocked and owner-signed phones.

The attacker is the phone's operating system. Every request to secure
hardware arrives through `In`, so the attacker chooses the challenge, fills in
the application identity, starts operations, decides what the screen shows
while a credential is presented and supplies the bytes to sign. Thirteen rules
cover secure hardware (manufacture, the boot state the bootloader reports,
two key-generation rules that differ only in use policy, the three-step
authenticated signing operation and unauthenticated signing) and the PC
(ceremony challenge, enrollment, request, acceptance). `PcEnrollsAttestedKeys`
takes the boot state of each key from the attacker and accepts any value.

Trusted premises, none of them proved here: secure hardware follows its key
policy in every boot state; an attestation key certified under the pinned
root has not left its hardware; signatures are unforgeable. `CertifiedAttester`
abstracts chain validation, profiles and revocation. The model does not say
who presented the credential that `HardwareChecksAuthentication` accepted:
the KeyMint interface itself states that an operating system which has
captured the lock-screen credential can present it.

| Lemma | Kind | Expected verdict |
| --- | --- | --- |
| `unlocked_phone_enrolls_and_approves_trace` | exists-trace | verified, with both keys' boot state fixed at `'unverified'` |
| `enrolled_approval_key_is_hardware_made_with_per_use_authentication` | all-traces | verified |
| `hardware_held_private_keys_stay_secret` | all-traces | verified |
| `accepted_approval_needs_hardware_authentication_for_that_signature` | all-traces | verified |
| `one_hardware_authentication_signs_at_most_once` | all-traces | verified |
| `authentication_is_not_bound_to_what_the_screen_showed` | exists-trace | verified: an accepted approval whose authentication showed something other than the request |

Run 43601385971 (`341893e`, 2026-11-14) reported `passed: true` for all 29
rows of the manifest. The six rows above verified, each in its own invocation,
in 33, 7, 8, 10, 10 and 26 steps, and both negative controls below falsified
both of their targets with a trace.

The last row is a limit, not a goal. It is required to exist so that the
model cannot be read as proving that the person saw what they approved. No
attestation proves that on any phone, locked or not.

No universal lemma mentions the boot state. That absence is the result: the
four conclusions hold for every value the attacker gives it.

| Model operation | Implementation boundary |
| --- | --- |
| A certified attester signed the description | `crates/android-attestation/src/lib.rs`: `verify_with_anchors`; `src/chain.rs`, `src/roots.rs`, `src/revocation.rs` |
| Challenge, use policy per role, application identity | `crates/android-attestation/src/description.rs`: `verify_description`, `authorizations`, `application_id` |
| Every boot state accepted and carried forward | `description.rs`: `root_of_trust`, `BootAssurance`; `lib.rs`: `VerifiedKeyBundle::boot_assurance` |
| An approval is a signature by the enrolled approval key | `crates/approval-protocol/src/lib.rs`: `SignedDecision::verify`. Binding, replay and revocation are the request model's, not repeated here |
| Secure hardware's key generation, operations and tokens | Android KeyMint and its authenticators. Trusted premise |

`description.rs` and `lib.rs` are source-bound in the manifest, so a change to
the verifier's policy needs this model looked at again.

### Negative controls

`unchecked-key-attestation` replaces exactly

```text
Eq(verify(approval_attestation, approval_description, approval_attester), true), // CANARY_KEY_ATTESTATION
```

with a comparison of that `verify` term against itself, marked
`// CANARY_KEY_ATTESTATION_DISABLED`. The attacker then enrolls a key it made
itself and approves with it.

`approval-key-without-authentication` replaces exactly

```text
'per-use-authentication', approval_state, 'release-application'> // CANARY_APPROVAL_USE_POLICY
```

with the same line carrying `'no-authentication'`, marked
`// CANARY_APPROVAL_USE_POLICY_DISABLED`. The attacker then enrolls a genuine
hardware key that needs no authentication as the approval key and signs with
it at will.

Each control must falsify both
`enrolled_approval_key_is_hardware_made_with_per_use_authentication` and
`accepted_approval_needs_hardware_authentication_for_that_signature` with an
actual trace. The manifest now holds 23 positive rows and 6 controls in four
models, 29 rows in all; the 21 that were there before are unchanged.

This is a symbolic contract. It proves nothing about a particular phone's
secure hardware, about Android's biometric pipeline, or about whether a
manufacturer's hardware still attests after its bootloader is unlocked.

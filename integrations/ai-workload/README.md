# AI provider lifecycle through Zero Workload

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Implementation b0258b63f5f19c9204f5763a7e74f74129db9dca links the existing Zero Workload component to Mini Horizon V2 and canonical-runtime fc233b1694bd8093802473a895d412a05be5fe9b. The canonical AMF dependency remains a71d5aa57d01c752aba6074050e9cb1c13415643.

## Trusted composition

1. Stage the tenant's ai.local-llm / ai.local-inference or ai.r2d2 / ai.distributed-intelligence slot through Catalogues::stage_intelligence_provider. This supplies no approval or inference readiness.
2. Build Deployment from the independently verified installation. Pin its catalogue metadata digest and provider ID. Use an empty environment, a bounded deadline, NonIdempotent, ZeroNative and ZeroProtected. Never pass a user-selected executable or arguments from a request. The host and destination must independently validate the actual artifact, app identity, installation, approved resource policy and deployment generation.
3. Supply Supervisor::protected with the SSDB canonical port, trusted live Identity, independent AmfEffectBoundary, enrolled Zero Workload runtime and a host-provisioned LaunchJournal opened on a dedicated canonical SSDB table. The deployment's service and provider IDs must coincide. Publish provider/start as a write in the canonical service manifest. The Guard issuer binds the exact Deployment::grant_payload bytes, verified caller, revision, expiry and one-use nonce. Changing arguments invalidates the grant. A grant for ai.infer cannot start a provider.
4. Start with a verified session, nonce and expiry. Only the private destination receives a successful dispatch. It can attempt one spawn. The supervisor retains the admission receipt for host-only status and stop. Stop closes the AMF node before cleanup. Keep the supervisor until cleanup is confirmed. Do not retry an ambiguous launch. No PID, filesystem or shell control is exposed to the caller.

The supervisor does not supply Arcum Auth, Arcum Shield, package verification, protected broker enrollment, task recovery or model inference. Those remain deployment responsibilities. No production daemon or command-line activation was installed. The AI workload and Terminal canonical consumers now share the exact V2 4b79b000835cc84a01c6c8a5a068a22e679b6ccc pin. The optional Terminal host composition is discovery-only; production AI launch still requires a qualified deployment and independent destination authority. No remote model or ANP path was added.

## Verification

Run from this directory as a non-root Linux user with /usr/bin/sleep available and read access to the pinned repositories.

```sh
cargo build --locked
cargo fmt --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

Rust 1.89 passed three tests and strict Clippy with local Cargo source replacement for pinned private GitHub sources. Tests use the canonical in-memory Guard, durable registry and catalogue fixtures. Only a private test path uses Host OS mode. Both provider slots ran a harmless sleep process through the actual Zero Workload backend and verified matching receipt fingerprints and completed cleanup. Tests rejected substituted arguments, stale metadata, a wrong pilot, missing and replayed grants, destination denial before and after Guard, Host OS fallback and missing Zero authority. No live SSDB, CP167 owner channel, local LLM model or R2D2 process was qualified.

## Exact R2D2 ARM64 CLI acceptance on ERA

R2D2 commit 981fe34a3fe81630c48b5fa1f619e8ec7d84eb46, tree
396abaa9b05c9848f49e344f2b98fb7a6b9a1c34, was recovered from the authorized
repository and all 37 Git blobs verified; its exact tree was reconstructed
in the private ERA lab. Rust 1.89 locked offline workspace tests passed
(26 tests), strict Clippy passed and optimized standalone binary built
(SHA-256 0dcf58fec7039cec27413f45899e315d0c0a205d44477e48286339ab24641448).
All four actual CLI synthetic commands returned their pass marker:
demo-cycle, embedded-check, governance-check and offline-check; unknown
command refused. The pinned CLI has no generic production service
listener, inference API, model transport, or qualified remote ANP route.

A new ignored, opt-in integration test exercises that exact executable
through the existing AMF Guard + receipt-bound Zero Workload Host OS test
adapter, with each of the four fixed CLI commands bound to a separate
synthetic grant. The exact artifact digest is checked, every observed task
exited 0 with matching admission and execution receipt and complete
cleanup, and grant replay was refused. Run with R2D2_LAB_BIN and
R2D2_LAB_SHA256 pointing to a separately built exact private fixture:

```sh
cargo test --locked --offline --lib tests::r2d2_exact_cli_through_receipt_bound_host_fixture -- --ignored --exact
```

Three ordinary AI workload tests and strict Clippy also passed on ERA.
This is actual R2D2 synthetic execution, not proof of protected
Zero-native mode, production inference, a model, a live R2D2 daemon or
deployed provider qualification. The slot stays unqualified until the
trusted runtime has real deployment evidence and authority. The R2D2
source itself is not included in this public integration repository.
AI work, NOT RELEASE, not independently reviewed by a human specialist.

## Actual local llama.cpp CPU inference fixture on ERA

The local-LLM Host OS test now executes independently verified,
real ARM64 CPU inference, not a sleep process. Only a tiny public
synthetic test model and fixed synthetic prompt are used. No model,
binary or generated output is distributed in this repository.

- llama.cpp official [b13735 Ubuntu ARM64 release](https://github.com/ggml-org/llama.cpp/releases/tag/b13735),
  archive SHA-256 1dc76c337e1f57d57fcd62eb429d339a52b83dc3e7acdbc32569e47b4e468261;
  verified executable llama-completion SHA-256
  aa5666db4c6d913a4394a1451c632aa77cfa19df773189bc6935872fba07d1aa.
- Public test artifact from [ggml-org/test-model-stories260K](https://huggingface.co/ggml-org/test-model-stories260K),
  pinned revision 479896ec924af6d40fd419ab8f4d1eb2101de00d,
  stories260K-f32.gguf, 1,185,376 bytes, SHA-256
  270cba1bd5109f42d03350f60406024560464db173c0e387d91f0426d3bd256d.
  This is a synthetic CPU smoke-test fixture derived from the MIT-licensed
  [TinyLlamas series](https://huggingface.co/karpathy/tinyllamas); no
  production-model suitability or converted artifact release is claimed.

The standalone CPU executable ran as the unprivileged test user with
an empty environment and isolated network, fixed prompt, 12 prediction
tokens, context 128, one thread, no GPU and deterministic seed. It
generated nonempty output (43 bytes, SHA-256
2e2a44f376902c3ae7b06c0817cf6658e4878a05b1ce51a0180c179fb2601ab5;
11 measured evaluation runs). No prompt or output content was published.

The ignored opt-in integration test verifies both artifact digests and
binds their pair to a synthetic canonical provider metadata digest and
fixed exact invocation grant. Substituting the model path after grant
issuance is refused before spawn. The same real CPU invocation through
the AMF Guard and Zero Workload Host OS fixture exits successfully,
returns a matching execution receipt, has complete cleanup and refuses
grant replay. This is an actual inference process proof, not a model
service, protected runtime, production policy qualification or live
panel activation.

Run only in a disposable test namespace with the exact verified artifacts
already present; supply absolute LLM_LAB_BIN, LLM_LAB_MODEL and their
LLM_LAB_BIN_SHA256, LLM_LAB_MODEL_SHA256:

```sh
cargo test --locked --offline --lib tests::local_llm_exact_fixture_through_receipt_bound_host -- --ignored --exact
```

ERA ARM64 Rust 1.89: ordinary AI tests and strict Clippy passed; the
actual receipt-bound CPU fixture passed, exit 0 (0.14s). The new slot
remains unqualified for deployed use. AI work, NOT RELEASE, not
independently reviewed by a human specialist.

## Receipt-bound management observation

The host-only supervisor now exposes a bounded ProviderLifecycleObservation
for a future trusted management composition. It distinguishes NotStarted
from Unconfirmed (a spawn was attempted but admission or query evidence is
unavailable), Running (observed current receipt-bound task), CleanupPending
and Stopped (only matching terminal execution receipt and complete cleanup).
The configured mode and required profile are separate from an actually
observed profile. Normal live Host OS queries report pending cleanup;
incomplete cleanup is not treated as a live, healthy provider. An authority
loss does not become a false stopped status.

The observation exposes neither process IDs, raw command, model path,
credentials nor output. It always reports inference_ready=false: process
receipts cannot qualify an inference transport. It remains a host-only
method and any client or panel read requires a separately authorized
scope check. No deployed panel or preference was changed.

ERA ARM64 Rust 1.89: four ordinary tests passed, two ignored opt-in
fixture tests separately executed and passed with the exact local
llama.cpp and R2D2 artifacts, and strict Clippy passed. The real
receipt-bound fixtures now verify Stopped, HostManaged evidence and
no inferred inference readiness. The unready Zero Native fixture reports
Unconfirmed instead of a false stopped/running or protected status.
AI work, NOT RELEASE, not independently reviewed by a human specialist.


## Restart-safe one-shot launch custody

A process-local attempt flag is not evidence of prior-generation absence.
The host must provision a dedicated canonical SSDB table with the existing
AMF storage schema (!text unique key, bytes value). Open it through
LaunchJournal::open using the independently provisioned connection and
table, and reuse that exact enrolled storage identity across restarts
and deployment revisions. No app input selects the table; no production
schema creation or migration is performed by this integration.

The journal key is tenant/router/provider scoped and intentionally stable
over changed task attempts, artifact metadata and policy generations.
Following Guard authorization, an atomic compare-put from absence to the
exact deployment payload digest precedes spawn. A successful reservation
is followed by fresh identity, full canonical catalogue digest/revision,
independent destination-policy and expiry checks. This is not another
Guard consumption. Admission records retain the exact receipt fingerprint.
A reservation conflict, storage outage or indeterminate write cannot
launch a replacement. Even a new valid grant cannot supersede a prior
unreconciled attempt.

A fresh supervisor reports Unconfirmed when a prior reservation exists
or journal evidence is unavailable. It does not reconstruct process
handles from stored identifiers. Current-process terminal observations
still require the matching execution receipt and completed cleanup.
No journal clear, automatic retry or cross-restart closure is invented;
a future trusted, exact-receipt reconciliation workflow must qualify
replacement. Restoring an older journal or changing enrollment identity
would invalidate this proof and is not qualified. Production anti-rollback
and protected Zero authority remain separate release gates.

The dedicated opt-in disposable test uses the actual canonical SSDB CLI,
a fresh enrolled test database, two independent Rust test processes,
and an engine stop/restart between phases. The first process records the
exact receipt of a harmless Host OS workload; the second sees the prior
record, reports Unconfirmed and refuses a replacement despite a fresh
valid synthetic Guard grant. The harness cleans its own test database.
Run as an unprivileged user with qualified SSDB_BIN and SSDB_SHA256:

    sh scripts/test-native-launch-restart.sh

This is not panel acceptance, production inference readiness, or physical
power-loss/rollback qualification. AI work, NOT RELEASE, not independently
reviewed by a human specialist.

ERA ARM64, Rust 1.89, locked offline, isolated network: eight ordinary
tests passed, including concurrent reservation, simulated committed/lost
reservation reply, fresh-supervisor refusal, changed deployment generation
and post-reservation policy loss. Strict all-target Clippy and optimized
release library build passed. Actual canonical SSDB CLI SHA-256
ce5cd4d24075b15bf8ed31f5d31f8fbb276b654d89f3cbecfeb65867f7ab5174:
both seed and check process phases passed after engine stop/restart
(AI-JOURNAL-DISPOSABLE-NATIVE-RESTART-PASS). Exact local llama.cpp and
R2D2 receipt-bound fixtures also passed again. No live service, enrolment
or production database was changed.

## Recovery inventory and stale-archive rehearsal

A signed installation/restore manifest must include the dedicated AI
launch journal and independently bind its retained current enrollment
identity, tenant/router/provider scope and restored archive role. A
signature over an older archive cannot prove that it contains the latest
launch record. No journal state may be omitted, substituted, cleared,
or treated as a new provider just because a restore created a new
enrollment or a deployment changed routers.

For recovery while the current journal is independently retained, use
LaunchJournal::open_recovery(current_connection, restored_connection,
table_name). Both connection roles must come from trusted lifecycle
custody; they must not be chosen by the restored archive or an app.
The method rejects the same descriptor path, but different paths are
not themselves proof of independent enrollment authority. The restored
store can veto an admission and is never written by this journal. Only
the retained current journal atomically reserves and records admission.
Either store having prior or unavailable evidence leaves the observation
Unconfirmed and refuses replacement. A genuinely new slot must be
absent in both and still pass the current Guard, identity, catalogue,
destination and atomic reservation checks.

The new disposable harness takes a real native SSDB backup before launch
and restores/reconnects it while current, under a separate enrollment.
It then records a real prior launch in the original journal, stops the
engine and verifies native SSDB refuses restoring that unchanged older
archive (backup manifest or ciphertext failed verification). It does not
work around the refusal. The previously valid archival enrollment is now
stale relative to the original journal. Restart the engine and exercise
the exact recovery constructor with these independent enrolled views.
The archived view is deliberately authentic but missing the launch row.
A prior slot is still Unconfirmed and a fresh grant cannot spawn it.
The positive control is a genuinely independent provider absent from both
journals; its exact receipt and cleanup are verified and no archived row
is written. An independently provisioned router has a separate scope;
moving an existing logical provider to that router is NOT a new-slot
authorization or a tested handoff.

Run only against a disposable database using the already verified SSDB CLI:

    sh scripts/test-native-launch-archive.sh

This does not implement protection against rollback or loss of the
retained current journal, independently attest its identity, authorize a
router migration or qualify a signed production restore. If that current
custody cannot be established, do not activate the restored provider or
fall back to an archive-only journal. No live state is touched.
AI work, NOT RELEASE, not independently reviewed by a human specialist.

ERA ARM64 Rust 1.89 locked offline, isolated network: nine ordinary tests,
strict all-target Clippy and optimized release library build passed.
The verified canonical SSDB binary from the previous checkpoint was
used unchanged. Its native restore rejected the unchanged earlier archive
after the current journal advanced. The separately restored earlier
enrollment remained stale, while the original restart test and the
recovery test both passed (AI-JOURNAL-LATE-ARCHIVE-REFUSED and
AI-JOURNAL-DISPOSABLE-NATIVE-ARCHIVE-PASS). Fresh provider launch, exact
terminal receipt and cleanup passed; the archived rows were unchanged.
This confirms the particular retained-current recovery case, not a
general anti-rollback property or signed live restore.

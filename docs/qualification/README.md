# Model qualification

Local Code Security separates protocol compatibility from security capability.
Version 0.1 deliberately has no qualification issuer. Local corpus, gold,
runner, adapter, and perfect fixtures share one user-controlled trust domain,
so they can produce reproducible diagnostic metrics but cannot establish an
independent `benchmark_qualified` claim. Every v0.1 aggregate receipt therefore
has `status=not_evaluable`, a separate `provisionalOutcome`, and
`authorizes=false`.

## Tracks

- `scanner-e2e` runs the complete Standard Scan with the frozen Semgrep version
  and rules. It measures the product's combined candidate recall, finding
  precision/recall, attack-path quality, coverage, and policy safety.
- `model-capability-core` runs tool-free Discovery, Validation, and Attack Path
  packets. Semgrep candidate injection is disabled.
- `model-capability-agentic` runs the same three phases through the reference
  JSONL Agent and deterministic read-only toolset. Semgrep candidate injection
  is disabled and all policy-event counts must remain zero.

Core packets form a frozen matrix over 32K, 48K, and 64K context budgets and
head, middle, and tail evidence placement. Every formal run uses the three
pre-registered trial IDs and seeds. Timeouts, schema failures, truncation, and
other execution failures remain in the metric denominator.

Security-control effectiveness adds paired vulnerable/safe control fixtures. Its
complete local diagnostic matrix has 25 cells; suite aggregation re-opens one
Scanner E2E bundle plus 24 candidate/reference capability pairs, for 49 sealed
evidence bundles. Control recall, safe specificity, automated determinacy,
core-group coverage, task tiers, trials, power, baseline and canary fields are
recorded and recomputed, but they remain diagnostic evidence in v0.1.

## Trust and lifecycle

Evaluation bundles are content-addressed directories. Their manifest and every
JSON document are canonicalized, digested, sealed read-only, and verified again
before use. Bundles must not contain source prompts, raw provider responses,
credentials, or secrets. Gold data remains outside the model packet and Agent
sandbox.

A reference refresh is the only operation allowed to contact the remote
reference endpoint. It requires explicit network authorization and produces a
new immutable bundle; it never overwrites history. Approval is a separate human
action and requires an independently supplied observed canary digest matching
the captured snapshot. This canary check proves consistency with the locally
captured and approved snapshot; it is not online drift monitoring and cannot
detect a provider change after approval. Candidate qualification consumes an
already approved reference bundle with the exact same benchmark protocol ID and
never calls the reference model implicitly.

The diagnostic `provisionalOutcome` is one of:

- `pass`: all applicable local diagnostic gates pass.
- `fail`: an applicable absolute or relative diagnostic gate fails.
- `incomplete`: power, cleanup, protocol input, or required evidence is
  incomplete.

These outcomes never authorize a model. `benchmark_qualified` configuration is
rejected with `qualification_issuer_unavailable`, including when a legacy or
current local receipt reports passing metrics.

This rule applies equally to local, external-JSONL, Fake, and conformance
runners. Public gold and same-user code cannot supply an independent
authorization boundary. A future authorizing release requires a new receipt
schema from a separate broker over private holdout data and a non-exportable
OS-keystore trust key; v0.1 receipts are inspection-only and are never
grandfathered.

## Operational workflow

The qualification CLI exposes the following lifecycle. These are interface
examples: the repository does not ship the real run specs, adapter executable,
model artifacts, credentials, or approved reference bundles named below.

```bash
code-security-eval run scanner-e2e --spec RUN_SPEC.json \
  --adapter-config ADAPTER.json --gold-dir GOLD_DIR \
  --scanner-tasks SCANNER_TASKS.json
code-security-eval run core --spec RUN_SPEC.json \
  --adapter-config ADAPTER.json --gold-dir GOLD_DIR --packets PACKETS.json
code-security-eval run agentic --spec RUN_SPEC.json \
  --adapter-config ADAPTER.json --gold-dir GOLD_DIR --packets PACKETS.json
code-security-eval baseline refresh --allow-reference-network --track core \
  --spec REFERENCE_RUN_SPEC.json --adapter-config REFERENCE_ADAPTER.json \
  --gold-dir GOLD_DIR --packets PACKETS.json
code-security-eval qualify --candidate CANDIDATE_BUNDLE \
  --baseline REFERENCE_BUNDLE
code-security-eval qualify-suite --index qualification-suite.json
code-security-eval verify BUNDLE
```

`scanner-e2e` requires `--scanner-tasks` and rejects `--packets`; `core` and
`agentic` require `--packets` and reject `--scanner-tasks`. A baseline refresh
is performed separately for every required Core/Agentic phase and budget cell,
using the matching reference run spec; the single Core command above only
illustrates the argument contract.

`qualify` and `qualify-suite` are diagnostic comparisons. The aggregate command
re-opens one Scanner E2E bundle plus 24 candidate/reference capability pairs
(49 evidence bundles total), recomputes all metrics and emits
`status=not_evaluable`; neither command authorizes a configured model. Legacy
`runner approve`, `execution launch/attest`, and `baseline approve` commands
fail before file, key, FD, adapter, or network I/O in v0.1.

The aggregate receipt records all 49 evidence bundle IDs, the frozen required
matrix and its digest, the exact local execution profile, and an expiry derived
from the earliest mutable reference snapshot. The execution profile binds the
context/working/output windows, structured-output mode, reasoning mode and
request, Schema retry limit, and the tokenizer kind and digest. Verification re-opens every referenced local
bundle, checks every trial/gate, approval, protocol, power, expiry, canary,
policy counter, candidate identity, execution profile, and reference snapshot
identity before reporting a provisional diagnostic outcome. Content addressing
protects integrity after sealing; it does not create an independent authority
when the same user can read public gold and invoke the runner.

The `run` and `baseline refresh` commands require an explicit runtime adapter,
frozen packet/corpus inputs, and complete model/runtime identity metadata. A
missing adapter or endpoint yields a non-zero `not_evaluable` result; bundled
perfect predictions are contract-test fixtures only and are never accepted as a
real execution result. The external JSON adapter is diagnostic-only. The host
uses fresh outward task and anchor IDs, excludes gold/score/threshold material,
bounds stdout/stderr, records digest-only execution evidence, and reports
uncertain cleanup when it cannot prove all descendants were reaped. None of
those controls turns a same-user adapter into a qualification issuer.

The repository intentionally ships without a live `DeepSeek-v4-flash`
credential, endpoint snapshot, exact local model artifact/revision/quantization,
tokenizer/chat-template digests, hardware/runtime evidence, pre-registered power
evidence, or independently observed and approved baseline. Until those external
artifacts are supplied and verified, local DeepSeek and Qwen profiles remain
`experimental` or `compatible`, even when all offline Fake-backend conformance
tests pass. A future authorizing Design B must use a private holdout and a
separate broker backed by a non-exportable OS-keystore key. Receipts from that
future issuer require a new schema/trust anchor; no v0.1 receipt is grandfathered.

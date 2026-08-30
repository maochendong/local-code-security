# Model qualification

Local Code Security separates protocol compatibility from security capability.
An OpenAI-compatible endpoint can be used experimentally after its transport,
context-window, structured-output, and cancellation tests pass. It is not
`benchmark_qualified` until a sealed candidate bundle passes both the absolute
Scanner E2E gates and the phase-by-phase comparison against an approved
`DeepSeek-v4-flash` reference bundle.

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

The result is one of:

- `benchmark_qualified`: all absolute gates pass, all required phase/tier gates
  pass, the one-sided 95% paired cluster bootstrap lower bounds are at least
  -0.05, and the pre-registered power requirement is met.
- `provisional`: observed quality may pass, but statistical power is
  insufficient. This is not a supported-profile claim.
- `not_qualified`: an applicable absolute or relative capability gate fails.
- `not_evaluable`: protocol inputs do not match, the reference is missing,
  unapproved, expired, or canary-drifted, or required execution evidence is
  unavailable.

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
code-security-eval baseline approve REFERENCE_BUNDLE \
  --observed-canary-digest SHA256
code-security-eval qualify --candidate CANDIDATE_BUNDLE \
  --baseline APPROVED_REFERENCE_BUNDLE
code-security-eval qualify-suite --index qualification-suite.json
code-security-eval verify BUNDLE
```

`scanner-e2e` requires `--scanner-tasks` and rejects `--packets`; `core` and
`agentic` require `--packets` and reject `--scanner-tasks`. A baseline refresh
is performed separately for every required Core/Agentic phase and budget cell,
using the matching reference run spec; the single Core command above only
illustrates the argument contract.

`qualify` is a cell-level diagnostic comparison. A passing result is reported
as `component_qualified` with `scope=capability_cell` and
`authorizesModelProfile=false`; it never authorizes a configured model by
itself. `qualify-suite` is the only command that can seal an authorizing
`benchmark_qualified` receipt. Its index must contain one passing Scanner E2E
candidate plus approved candidate/reference pairs for both Core and Agentic
Discovery, Validation, and Attack Path at 32K, 48K, and 64K.

The aggregate receipt records all 37 evidence bundle IDs, the frozen required
matrix and its digest, the exact local execution profile, and an expiry derived
from the earliest mutable reference snapshot. The execution profile binds the
context/working/output windows, structured-output mode, reasoning mode and
request, Schema retry limit, and the tokenizer kind and digest. A configured
`benchmark_qualified` profile must use a real local tokenizer file whose bytes
match both configured digests. Verification re-opens every referenced local
bundle, checks every trial/gate, approval, protocol, power, expiry, canary,
policy counter, candidate identity, execution profile, and reference snapshot
identity before configuration may grant qualification. This is a local
content-addressed trust boundary, not a cryptographically signed remote
attestation; the operator who controls the local bundle/approval store remains
trusted. Remote artifact revisions, server fingerprints, and provider metadata
are likewise operator-reviewed claims in this local trust model, not
cryptographically verified provider attestations.

The `run` and `baseline refresh` commands require an explicit runtime adapter,
frozen packet/corpus inputs, and complete model/runtime identity metadata. A
missing adapter or endpoint yields a non-zero `not_evaluable` result; bundled
perfect predictions are contract-test fixtures only and are never accepted as a
real execution result. The external JSON adapter is operator-trusted local code,
not an OS sandbox: the host limits inherited environment names, invokes a command
array without a shell, bounds stdout/stderr, and kills timed-out process groups,
but the operator remains responsible for the executable and its filesystem and
network permissions.

The repository intentionally ships without a live `DeepSeek-v4-flash`
credential, endpoint snapshot, exact local model artifact/revision/quantization,
tokenizer/chat-template digests, hardware/runtime evidence, pre-registered power
evidence, or independently observed and approved baseline. Until those external
artifacts are supplied and verified, local DeepSeek and Qwen profiles remain
`experimental` or `compatible`, even when all offline Fake-backend conformance
tests pass.

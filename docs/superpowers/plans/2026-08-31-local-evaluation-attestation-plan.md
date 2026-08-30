# Local Evaluation Execution Attestation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace self-reported evaluation provenance with installation-scoped Ed25519 execution and approval attestations.

**Architecture:** A focused attestation module owns encrypted key I/O and post-run signatures. External execution runs under a separately approved, mandatory sandboxed runner, produces an unsigned digest-only diagnostic bundle, and kills/reaps all Adapter processes before a separate signer is invoked. Qualification and AppConfig authorize only when a caller-supplied installation public key verifies every runner approval, execution, reference approval, and aggregate binding.

**Tech Stack:** Python 3.11, `cryptography` Ed25519, RFC 8785 canonical JSON, pytest, Ruff, mypy.

**Spec:** `docs/superpowers/specs/2026-08-31-local-evaluation-attestation-design.md`

## Global Constraints

- One Ed25519 authority per installation; rotation invalidates all old grants.
- Private key bytes and passphrases never enter artifacts, JSONL requests, argv,
  environment variables, stdin pipes, logs, error text, or child processes.
- `run` and `baseline refresh` never open a private key; post-run signing never
  starts or imports an Adapter executable.
- Key files are regular, non-symlink, single-link, bounded, descriptor-pinned reads.
- Execution transcripts contain digests and bounded telemetry only; no raw content.
- Fake, conformance, or injected handlers cannot produce authorizing attestations.
- All 49 aggregate inputs use the same explicitly trusted authority.
- All authorizing executions use an authority-approved immutable runner identity
  and a mandatory proven evaluation sandbox; every fallback is diagnostic-only.
- Outward task and evidence anchor IDs are fresh random values and contain no
  stable fixture, tree, packet, suite, cluster, or evidence identity or digest.
- Do not modify Task 8 documentation or release gates.

---

### Task 1: Secure Ed25519 authority

**Files:**
- Create: `src/code_security/evaluation/execution_attestation.py`
- Modify: `pyproject.toml`
- Modify: `uv.lock`
- Test: `tests/unit/test_eval_execution_attestation.py`

**Interfaces:**
- Produces: `initialize_authority(key_dir: Path) -> AuthorityPaths`
- Produces: `load_private_authority(path: Path) -> PrivateExecutionAuthority`
- Produces: `load_trusted_authority(path: Path, expected_digest: str) -> TrustedExecutionAuthority`

- [ ] Write RED tests for atomic no-overwrite creation, exact modes, symlink/hardlink/size rejection, wrong digest, sign/verify, and no private material in serialized statements.
- [ ] Run `uv run pytest tests/unit/test_eval_execution_attestation.py -q` and observe missing interfaces.
- [ ] Implement raw Ed25519 key generation/loading and strict canonical statement signatures.
- [ ] Add `cryptography>=50,<51` as a direct dependency and refresh the lock without changing unrelated versions.
- [ ] Run the focused test, Ruff, and mypy until green.

### Task 2: Fresh Adapter task IDs and digest-only transcript

**Files:**
- Modify: `src/code_security/evaluation/external_adapter.py`
- Modify: `src/code_security/evaluation/run_inputs.py`
- Test: `tests/integration/test_eval_external_adapter.py`

**Interfaces:**
- Produces: `ExternalExecutionTranscript.to_mapping() -> dict[str, object]`
- Changes: `ExternalJsonAdapter.invoke` generates its own random task ID.
- Changes: Adapter config v2 removes `evaluationProvenance`.

- [ ] Write RED tests proving repeated identical invocations receive different random IDs and none equals or contains a packaged suite/tree/packet digest.
- [ ] Write RED tests for strict, bounded transcript records with request, response, normalized-result, trial, task-binding, status, and telemetry digests only.
- [ ] Implement `secrets.token_hex(32)` IDs, request binding, response digesting, result finalization, and strict config v2.
- [ ] Run Adapter integration tests, Ruff, and mypy until green.

### Task 3: Sign real run bundles only

**Files:**
- Modify: `src/code_security/evaluation/runner.py`
- Modify: `src/code_security/evaluation/cli.py`
- Modify: `src/code_security/evaluation/qualification_receipt.py`
- Test: `tests/integration/test_eval_runner_fake.py`
- Test: `tests/e2e/test_eval_cli.py`

**Interfaces:**
- Produces: `attest_run_material(material, transcript, authority, purpose) -> EvalRunMaterial`
- Produces: `verify_execution_attestation(bundle, authority, expected_purpose) -> VerifiedExecutionAttestation`

- [ ] Write RED tests that unsigned perfect/conformance/injected-handler runs cannot authorize and that a private-key-backed external run signs request/response/result/profile/protocol/suite/packet/trial/content bindings.
- [ ] Implement content-digest construction and CLI `--attestation-private-key`; refuse signing injected handlers.
- [ ] Verify tampering or runner-version drift fails closed.
- [ ] Run runner/CLI focused tests, Ruff, and mypy until green.

### Task 4: Verify and re-sign reference approval

**Files:**
- Modify: `src/code_security/evaluation/cli.py`
- Modify: `src/code_security/evaluation/execution_attestation.py`
- Test: `tests/e2e/test_eval_cli.py`

**Interfaces:**
- Produces: `attest_reference_approval(manifest, documents, authority, source_bundle_id) -> dict[str, object]`

- [ ] Write RED tests that approve rejects unsigned/wrong-key reference execution and that copied execution signatures alone cannot authorize approval.
- [ ] Make approve require the private key, verify `reference_execution`, add approval, and sign `reference_approval` over the approved content and source binding.
- [ ] Run approval E2E tests and static checks until green.

### Task 5: Enforce the 49-bundle authority at qualification

**Files:**
- Modify: `src/code_security/evaluation/qualification_receipt.py`
- Modify: `src/code_security/evaluation/cli.py`
- Modify: `tests/support/qualification_suite.py`
- Test: `tests/integration/test_qualification_receipt.py`
- Test: `tests/e2e/test_eval_cli.py`

**Interfaces:**
- Changes: aggregate seal/verify accepts `TrustedExecutionAuthority` and stores `authorityDigest`.
- Changes: structural verification without authority is non-authorizing.

- [ ] Write RED exploits for unsigned, mixed-key, embedded self-key, wrong purpose, transcript/content tamper, and a perfect fake 49-bundle matrix.
- [ ] Verify all 49 execution/approval attestations before existing metric gates and bind the aggregate receipt to the one authority digest.
- [ ] Require trusted public-key path and digest on qualify commands; keep verify without trust non-authorizing.
- [ ] Run receipt and CLI qualification suites until green.

### Task 6: Bind AppConfig to the installation authority

**Files:**
- Modify: `src/code_security/config.py`
- Test: `tests/unit/test_config_qualification.py`

**Interfaces:**
- Produces: installation-level `QualificationAuthorityConfig`.
- Changes: `benchmark_qualified` validation passes the AppConfig authority into aggregate receipt verification.

- [ ] Write RED tests for missing authority, wrong pinned digest, receipt signed by another authority, rotation, and a valid shared installation authority.
- [ ] Parse `[qualification_authority]` before model validation and prohibit ModelProfile-owned authority fields.
- [ ] Make AppConfig validation the only authorization path for benchmark-qualified receipts.
- [ ] Run config tests, Ruff, and mypy until green.

### Task 7: Final Task7 gates

**Files:**
- Test: all evaluation, config qualification, and full repository suites.

- [ ] Run the Task7 exact suite including authority, Adapter, runner, receipt, Config, CLI, packet placement, and hardlink tests.
- [ ] Run `uv run ruff check src tests` and `uv run mypy src/code_security`.
- [ ] Run `uv run pytest -q` and require zero failures.
- [ ] Run `git diff --check`, verify no Task8 files changed, and commit the complete trust hardening.

---

## Approved security amendment implementation

The following phases supersede Tasks 1-7 wherever those tasks allowed a private
key in the same process as external execution. Existing tests remain regression
coverage; amendment work proceeds through new public-seam RED/GREEN slices.

### Amendment A: Encrypted authority and signer input boundary

**Files:**
- Modify: `src/code_security/evaluation/execution_attestation.py`
- Modify: `src/code_security/evaluation/cli.py`
- Test: `tests/unit/test_eval_execution_attestation.py`
- Test: `tests/e2e/test_eval_cli.py`

**Interfaces:**
- Changes: `initialize_authority(key_dir, passphrase_source) -> AuthorityPaths` writes encrypted PKCS8.
- Changes: `load_private_authority(path, passphrase_source) -> PrivateExecutionAuthority` accepts only a validated TTY or numeric FD source.
- Produces: `PassphraseSource.from_fd(fd: int)` and `PassphraseSource.from_tty()`.

- [ ] RED: reject raw private keys, argv/env/stdin-pipe passphrases, unopened or non-numeric descriptors, descriptors without `FD_CLOEXEC`, non-TTY getpass, inherited child descriptors, unsafe/mutated encrypted key files, and wrong passphrases.
- [ ] GREEN: use bounded descriptor-pinned PKCS8 reads and `BestAvailableEncryption`; clear passphrase byte buffers where Python permits and never serialize or echo them.
- [ ] Verify init/signing commands load the private key only after all subprocess work is complete.
- [ ] Run authority unit/E2E tests, Ruff, mypy, and commit this slice.

### Amendment B: Immutable runner identity and authority approval

**Files:**
- Create: `src/code_security/evaluation/runner_identity.py`
- Modify: `src/code_security/evaluation/external_adapter.py`
- Modify: `src/code_security/evaluation/cli.py`
- Test: `tests/unit/test_eval_runner_identity.py`
- Test: `tests/e2e/test_eval_cli.py`

**Interfaces:**
- Produces: `compute_runner_identity(config, model_profile, execution_profile, sandbox) -> RunnerIdentity`.
- Produces: `approve_runner(identity, authority) -> RunnerApproval`.
- Produces: `verify_runner_approval(approval, trusted_authority, recomputed_identity) -> VerifiedRunnerApproval`.

- [ ] RED: executable/cwd/config/dependency symlink, hardlink, mutation, size-overrun, profile drift, sandbox-profile drift, wrong authority, copied approval, and self-labelled fake runner all fail.
- [ ] RED: candidate/reference tracks may use different approved runner identities under the same authority; mixed authorities fail.
- [ ] GREEN: descriptor-pin and hash executable bytes plus immutable trees/config/dependencies, model/execution identity, protocol/runner version, sandbox backend/profile/probe, and allowed env names without secret values.
- [ ] Add `runner approve`; compute identity and complete the sandbox probe before opening the encrypted private key.
- [ ] Run runner identity/CLI tests, Ruff, mypy, and commit this slice.

### Amendment C: Authorizing evaluation sandbox and lifecycle proof

**Files:**
- Modify: `src/code_security/adapters/agent_sandbox.py`
- Modify: `src/code_security/evaluation/external_adapter.py`
- Test: `tests/unit/test_agent_sandbox.py`
- Test: `tests/integration/test_eval_external_adapter.py`

**Interfaces:**
- Produces: strict evaluation `SandboxSpec` denied roots and `SandboxProof`.
- Changes: `ExternalJsonAdapter` receives a verified runner approval and sandbox launcher for authorizing execution.
- Produces: bounded `ProcessLifecycleEvidence` for every transcript record.

- [ ] RED: probes catch readable authority key/dir, readable packaged gold/fixture file or directory, parent argv/process-info or macOS sysctl access, outside writes, and non-endpoint network.
- [ ] RED: Linux share-net, unsandboxed mode, unavailable/failed probes, escaped descendants, retained pipes, and incomplete reap evidence remain diagnostic-only.
- [ ] GREEN: render explicit macOS denies even below a broader allowed read root; use isolated Linux network only; stage only opaque runner/repository/work paths; never expose packaged evaluation assets.
- [ ] GREEN: unconditionally kill/reap the complete process group/namespace and drain bounded I/O on every exit path before producing lifecycle evidence.
- [ ] Run sandbox/Adapter tests on available platforms plus deterministic renderer/negative tests for the other platform; Ruff, mypy, and commit.

### Amendment D: Random outward anchor and host-only binding

**Files:**
- Modify: `src/code_security/evaluation/external_adapter.py`
- Test: `tests/integration/test_eval_external_adapter.py`

**Interfaces:**
- Changes: Adapter-visible packet contains fresh `taskId` and `anchorId`, plus non-authority placement data only.
- Changes: host transcript binds random IDs to the internal packet/evidence identity without exposing that mapping.

- [ ] RED: enumerate every packaged task/tree/fixture/cluster/packet/suite/evidence ID and digest and prove none appears in any outward request recursively.
- [ ] RED: repeated identical task invocations receive distinct cryptographically random task and anchor IDs; responses cannot swap either binding.
- [ ] GREEN: replace `evidenceAnchor.sha256` with random `anchorId`, offset, and length; retain stable identity and digest data only in host-side normalized transcript evidence.
- [ ] Run Adapter privacy tests, Ruff, mypy, and commit.

### Amendment E: Unsigned run then isolated post-run attestation

**Files:**
- Modify: `src/code_security/evaluation/bundle_attestation.py`
- Modify: `src/code_security/evaluation/cli.py`
- Test: `tests/unit/test_eval_bundle_attestation.py`
- Test: `tests/e2e/test_eval_cli.py`

**Interfaces:**
- Removes: `--attestation-private-key` from `run` and `baseline refresh`.
- Produces: `execution attest --source BUNDLE --runner-approval APPROVAL --purpose candidate_execution|reference_execution`.

- [ ] RED: run/refresh reject every private-key/passphrase argument and seal only unsigned diagnostics; injected/fake/conformance/unsandboxed/unapproved executions cannot be attested.
- [ ] RED: post-run signer test proves no Adapter import/start, verifies source sealing, full transcript/lifecycle/sandbox proof, runner approval and recomputed identity, then binds source bundle ID and approval ID/digest.
- [ ] GREEN: signer safely reads executable/tree/config only as data, opens the encrypted private key last, and seals a new attested bundle without modifying the diagnostic source.
- [ ] Change baseline approval to accept only separately attested `reference_execution` and to perform no Adapter work.
- [ ] Run bundle/CLI tests, Ruff, mypy, and commit.

### Amendment F: Aggregate runner-approval and installation-anchor binding

**Files:**
- Modify: `src/code_security/evaluation/qualification_receipt.py`
- Modify: `src/code_security/config.py`
- Modify: `tests/support/qualification_suite.py`
- Test: `tests/integration/test_qualification_receipt.py`
- Test: `tests/unit/test_config_qualification.py`

**Interfaces:**
- Changes: aggregate receipt lists the complete sorted set of `{runnerApprovalId, runnerApprovalDigest}`.
- Changes: every one of 49 evidence bundles must chain through one installation authority and one listed approved runner, while candidate/reference runner identities may differ.

- [ ] RED: omitted/unknown/duplicate approval, approval digest drift, same runner self-label, mixed authority, authority rotation, copied execution signature, and perfect conformance/fake matrices cannot authorize.
- [ ] GREEN: reopen 49 bundles, verify each runner approval and execution/reference approval, recompute the exact approval set, and bind it into the aggregate receipt and AppConfig authorization.
- [ ] Preserve the existing scanner/control absolute gates, 25-cell matrix, 49-bundle count, baseline/canary/power checks, and agentic zero-policy.
- [ ] Run receipt/config tests, Ruff, mypy, and commit.

### Amendment G: Final fail-closed gates

**Files:**
- Test: all evaluation, sandbox, config, and repository suites.

- [ ] Run encrypted-key, runner-approval, sandbox-probe, opaque-request, lifecycle, bundle-attestation, receipt-rotation, CLI, and AppConfig exploit tests.
- [ ] Run all Task7 exact qualification/evaluation tests without network or real secrets.
- [ ] Run `uv run ruff check src tests`, `uv run mypy src/code_security`, and `uv run pytest -q` with zero failures.
- [ ] Run `git diff --check`; confirm no Task8, README, release, or publication file changed; commit the amendment implementation separately from this design commit.

## Approved immutable-capsule amendment

This amendment supersedes Amendments B-E where they identify or copy a complete
working directory, rely on process-group cleanup, expose stable protocol identity,
or allow post-run signing of an otherwise publicly constructible diagnostic
document.  Design A below is the only Task 7 authorizing implementation.  Design
B (an OS-keystore execution broker with container or VM accounting) is future
work and is not implemented in this plan.

### Global frozen conditions

- The staged capsule is the only identity, approval, and execution object.
  Materialization and execution never return to the original runner tree.
- The execution-permit launcher starts or `exec`s only the fixed, digest-bound
  official host.  It never passes the lifecycle-key descriptor to a
  caller-selected program.
- The lifecycle descriptor is numeric, anonymous, non-inheritable, read and
  closed by the official host before Adapter construction, and its mutable bytes
  are cleared where Python permits.  It is never inherited by a child.
- Authorizing wire requests use a strict allowlist and expose no stable evaluation
  or model identity.  Unknown request fields are rejected.
- Authorizing failure never falls back to diagnostic.  Only an explicit
  diagnostic command or mode may produce diagnostic evidence.
- The sole authorizing platform is macOS, a literal loopback endpoint, and a
  self-contained single-process capsule.  Every wider platform or execution
  shape is diagnostic and `NOT_EVALUABLE`.

### Amendment H: Strict runner capsule and snapshot approval

**Files:**
- Modify: `src/code_security/evaluation/runner_identity.py`
- Modify: `src/code_security/evaluation/external_adapter.py`
- Modify: `src/code_security/evaluation/cli.py`
- Test: `tests/unit/test_eval_runner_identity.py`
- Test: `tests/integration/test_eval_external_adapter.py`
- Test: `tests/e2e/test_eval_cli.py`

**Public seams:**
- Produces: strict `RunnerCapsuleManifest.from_mapping()` and canonical mapping.
- Produces: `materialize_runner_capsule(manifest, source_root, stage_root)`.
- Changes: `compute_runner_identity` accepts only a materialized capsule.
- Changes: `runner approve` and authorizing execution use the same materializer.

- [ ] RED: mutate the original during and after materialization; replace a staged
  asset; supply missing, duplicate, unordered, escaped, symlinked, hardlinked,
  writable, oversized, or undeclared assets; prove the original is never read
  after the stage is sealed.
- [ ] RED: explicitly or indirectly include authority, gold, fixture repositories,
  perfect predictions, packaged control-suite/task-packet trust resources, or
  scanner task/gold input and require rejection.
- [ ] GREEN: descriptor-pin and hash-copy the exact positive asset list, seal the
  stage, compute a path-independent identity from that stage, and reverify it
  before/after every call and final sealing.
- [ ] GREEN: reject executable symlinks and symlink path components; allow only a
  self-contained regular single-link entrypoint for authorizing execution.

### Amendment I: One-shot permit launcher and lifecycle signatures

**Files:**
- Modify: `src/code_security/evaluation/execution_attestation.py`
- Modify: `src/code_security/evaluation/bundle_attestation.py`
- Modify: `src/code_security/evaluation/runner.py`
- Modify: `src/code_security/evaluation/cli.py`
- Test: `tests/unit/test_eval_execution_attestation.py`
- Test: `tests/unit/test_eval_bundle_attestation.py`
- Test: `tests/integration/test_eval_runner_fake.py`
- Test: `tests/e2e/test_eval_cli.py`

**Public seams:**
- Produces: authority-signed `ExecutionPermit` and one-shot permit ledger.
- Produces: fixed-host `launch_authorizing_run(...)` with an anonymous lifecycle
  key descriptor and no caller-selected executable.
- Produces: strict `LifecycleRecord` and `LifecycleReceipt` verification.
- Changes: `execution attest` accepts only a fully signed, unconsumed lifecycle.

- [ ] RED: a public perfect diagnostic, injected handler, fake executor, copied or
  replayed permit, wrong host/capsule/approval/profile/protocol/suite/packet/trial,
  expired permit, missing/duplicate/out-of-order call, unfinished call, and
  denominator drift cannot be attested.
- [ ] RED: launcher cannot target an arbitrary executable; host path symlink,
  hardlink, byte mutation, wrong digest, inherited descriptor, or Adapter start
  before descriptor close fails.
- [ ] GREEN: authority signs a short-lived one-shot delegation to a fresh
  lifecycle key; the terminated launcher delivers it only to the fixed verified
  host; the host signs every completed or failed invocation and one final receipt.
- [ ] GREEN: post-run verification consumes the permit ID atomically before
  loading the qualification private key last; artifacts remain digest-only.

### Amendment J: No-descendant macOS sandbox and local endpoint

**Files:**
- Modify: `src/code_security/adapters/agent_sandbox.py`
- Modify: `src/code_security/evaluation/external_adapter.py`
- Test: `tests/unit/test_agent_sandbox.py`
- Test: `tests/integration/test_eval_external_adapter.py`

**Public seams:**
- Changes: authorizing `SandboxSpec` is macOS, no-fork, literal-loopback only.
- Changes: `SandboxProof` records every independent probe assertion.

- [ ] RED: independently attempt fork, posix_spawn, child creation, setsid,
  authority/gold/fixture read and list, parent argv/sysctl/process inspection,
  outside write, another loopback port, and non-loopback network.  An unexecuted
  assertion fails rather than being inferred from an exit code.
- [ ] RED: `localhost`, DNS, remote endpoints, Linux share-net, unsandboxed,
  multiprocess and script/interpreter runners never authorize.
- [ ] GREEN: render deny-before-broader-allow macOS rules, wait and reap the only
  direct process, drain bounded I/O, and bind the complete proof to each lifecycle
  record.

### Amendment K: Strict private outward protocol

**Files:**
- Modify: `src/code_security/evaluation/external_adapter.py`
- Modify: `src/code_security/evaluation/run_inputs.py`
- Test: `tests/integration/test_eval_external_adapter.py`

**Public seams:**
- Produces: strict `code-security-eval-adapter/v2` request and config v3.
- Changes: host-only mappings rebind random outward identities to internal tasks.

- [ ] RED: recursively enumerate packaged corpus/suite/fixture/tree/cluster/packet/
  evidence/model/tokenizer/chat-template/protocol/approval/permit identities and
  prove none occurs in outward requests; reject every unknown outward key.
- [ ] RED: repeated identical invocations have unrelated random run, task and
  anchor handles and cannot exchange responses.
- [ ] GREEN: transmit only the allowlisted task context and necessary generation
  controls; keep all qualification bindings in the host transcript and permit.

### Amendment L: Versioned qualification migration and final gates

**Files:**
- Modify: `src/code_security/evaluation/qualification_receipt.py`
- Modify: `src/code_security/config.py`
- Modify: `tests/support/qualification_suite.py`
- Test: `tests/integration/test_qualification_receipt.py`
- Test: `tests/unit/test_config_qualification.py`
- Test: `tests/e2e/test_eval_cli.py`

- [ ] RED: legacy v1 approval/attestation/aggregate, mixed permits, omitted or
  repeated lifecycle chains, authority rotation, and perfect legacy evidence
  remain non-authorizing across all 49 reopened bundles.
- [ ] GREEN: require runner approval v2, capsule v1, lifecycle/execution
  attestation v2 and aggregate receipt v2 under the one AppConfig authority;
  candidate and reference runners may remain distinct.
- [ ] Run the original three-P0/two-P1 exploit reproduction suite, Task 7 exact
  gates, Ruff, mypy, and the complete no-network test suite.
- [ ] Confirm only the two engineering design documents changed in the design
  commit; commit the implementation separately and do not modify Task 8,
  README, release, or publication files.

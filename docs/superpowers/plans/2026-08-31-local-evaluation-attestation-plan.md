# Local Evaluation Execution Attestation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace self-reported evaluation provenance with installation-scoped Ed25519 execution and approval attestations.

**Architecture:** A focused attestation module owns secure key I/O, transcript validation, signing, and verification. External execution produces digest-only transcripts; CLI signing covers immutable run or approval material before normal content-addressed sealing. Qualification and AppConfig authorize only when a caller-supplied installation public key verifies every required bundle.

**Tech Stack:** Python 3.11, `cryptography` Ed25519, RFC 8785 canonical JSON, pytest, Ruff, mypy.

**Spec:** `docs/superpowers/specs/2026-08-31-local-evaluation-attestation-design.md`

## Global Constraints

- One Ed25519 authority per installation; rotation invalidates all old grants.
- Private key bytes never enter artifacts, JSONL requests, logs, or error text.
- Key files are regular, non-symlink, single-link, bounded, descriptor-pinned reads.
- Execution transcripts contain digests and bounded telemetry only; no raw content.
- Fake, conformance, or injected handlers cannot produce authorizing attestations.
- All 49 aggregate inputs use the same explicitly trusted authority.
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


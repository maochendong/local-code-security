# Executor Affinity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use test-driven development and execute each task in order.

**Status:** Implemented. Migration 4, exact-digest claiming, persisted-budget execution,
and focused affinity verification are complete; the whole-project release gate is
tracked by M3 Task 11.

**Goal:** Make queued scans claimable only by execution-compatible coordinators and enforce their submitted budgets.

**Architecture:** Store a versioned canonical capability digest with each scan, filter claims by exact digest, and reconstruct runtime budgets from scan context. Legacy rows remain visible but unclaimable.

**Tech Stack:** Python 3.12, SQLite migrations, pytest, Ruff, mypy

**Spec:** `docs/superpowers/specs/2026-08-30-executor-affinity-design.md`

## Global Constraints

- Do not modify checksums or SQL text of migrations 1 through 3.
- Legacy NULL affinity rows fail closed and remain queued.
- Resource limits are excluded from affinity and persisted limits are authoritative.
- Do not modify evaluation code or README.

---

### Task 1: Persist and claim by affinity

**Files:**
- Modify: `src/code_security/adapters/sqlite.py`
- Modify: `src/code_security/application/coordinator.py`
- Test: `tests/integration/test_sqlite_repository.py`
- Test: `tests/integration/test_coordinator.py`

**Interfaces:**
- `SQLiteScanRepository.submit(..., executor_affinity_digest: str)` persists affinity.
- `SQLiteScanRepository.claim_next(..., executor_affinity_digest: str)` filters it before FIFO ordering.
- `TaskExecutor.executor_affinity_digest` identifies coordinator capability.

- [x] Write failing migration, legacy-row, incompatible-head, and cross-repository takeover tests.
- [x] Run focused tests and confirm failures are caused by missing affinity behavior.
- [x] Add migration 4, context/record exposure, filtered claim SQL, and executor protocol property.
- [x] Run the focused tests to green.

### Task 2: Compute and submit capability identity

**Files:**
- Modify: `src/code_security/config.py`
- Modify: `src/code_security/application/bootstrap.py`
- Modify: `src/code_security/application/service.py`
- Test: `tests/unit/test_config.py`
- Test: `tests/unit/test_service_session.py`

**Interfaces:**
- `build_in_process_executor` returns an executor carrying a canonical affinity digest.
- Submission copies the executor digest into the scan row.

- [x] Write failing tests proving limits are excluded and execution identities are included.
- [x] Run tests and confirm distinct execution recipes currently collide or are absent.
- [x] Implement canonical versioned material and attach its digest to the executor.
- [x] Persist that digest through the submission service and run tests to green.

### Task 3: Enforce persisted budgets

**Files:**
- Modify: `src/code_security/application/bootstrap.py`
- Test: `tests/integration/test_deep_budget.py`

**Interfaces:**
- The runner parses `ScanContext.resource_budget` into `ResourceBudget` before creating phase backends.

- [x] Write a failing two-config test where current limits differ from submitted limits.
- [x] Confirm execution incorrectly uses current limits.
- [x] Parse and validate the persisted budget and remove `config.limits_for(context.mode)` from execution.
- [x] Run the budget regression to green.

### Task 4: Verification

**Files:**
- Test: all focused affinity, coordinator, service, config, SQLite, and budget suites

- [x] Run focused pytest suites.
- [x] Run Ruff on changed Python files.
- [x] Run mypy on `src`.
- [x] Run the final whole-project regression suite through M3 Task 11 so it observes the integrated
  tree rather than the affinity change in isolation (`1327 passed`, branch coverage `85.85%`).

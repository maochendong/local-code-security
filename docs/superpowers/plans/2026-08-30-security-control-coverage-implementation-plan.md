# Security Control Coverage v1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add deterministic, separately reported security-control coverage for the supplied access-control, session, API, file, privacy, transport, transaction, and mobile requirements without changing existing vulnerability identity.

**Architecture:** Keep the thirteen-surface vulnerability pipeline intact and add a bundled control catalog, deterministic applicability, bounded control-observation tasks, host projection, SQLite authority, and a sixth sealed `control-coverage.json` artifact. Control tasks reuse the configured discovery backend and JSONL Agent v1 lifecycle, while a distinct result Schema and prompt keep their evidence separate from generic candidates.

**Tech Stack:** Python 3.11-3.13, dataclasses/StrEnum, JSON Schema 2020-12, SQLite migrations and lease fencing, RFC 8785 canonical JSON, Semgrep 1.170.0, pytest/Hypothesis, Ruff, mypy strict, Hatch/uv.

**Spec:** `docs/superpowers/specs/2026-08-30-security-control-coverage-design.md`

## Global Constraints

- Preserve Candidate strong keys, Finding fingerprints, the thirteen `RiskSurface` values, and the JSONL protocol version `code-security-agent-jsonl/v1`.
- The catalog, prompt, Schema, mapping, and rule digests are trusted package resources and must participate in executor affinity.
- Repository content and model output are untrusted data; neither may create Control IDs, finalize applicability, or submit final control dispositions.
- Automatic dispositions are exactly `met`, `violated`, `not_applicable`, and `needs_follow_up`; `not_assessed` is restricted to `manual_evidence` controls.
- A complete automatic assessment may contain `met`, `violated`, or `not_applicable`; any automatic `needs_follow_up` makes the scan `completed_partial` with CLI exit code 2.
- Missing manual evidence remains visible as `not_assessed` and does not make automatic coverage incomplete.
- `met` requires a canonical, digest-verified positive evidence anchor. Absence of a Finding is never positive evidence.
- Control Candidate proposals must use the existing canonicalization, Validation, and Attack Path paths.
- Standard and Deep each run one concentrated control assessment. Deep repeats only generic discovery.
- The existing 128K profiles retain a 64K working context and at least 16K output reserve. A control pack contains 8-12 controls and must pass host token preflight.
- SQLite stores IDs, bounded rationale, canonical locations, digests, and cross-references; it must not store raw source, prompts, or model responses.
- Legacy scans without a control-catalog recipe marker and without the sixth artifact remain readable.
- Real-model qualification keeps all existing gates and adds control recall, specificity, determinacy, core-group, tier, trial, power, baseline, and canary evidence.
- Do not loosen filesystem containment, MCP repository authorization, Agent sandboxing, response limits, resource accounting, or sealed-bundle verification.

## File Map

New focused units:

- `src/code_security/domain/controls.py`: catalog domain types, applicability evidence, final assessment value objects, and structural invariant validation.
- `src/code_security/application/control_catalog.py`: bundled-catalog loading and deterministic profile detection from operator configuration, inventory, and chunks.
- `src/code_security/application/control_assessment.py`: pack construction, strict observation canonicalization, Candidate proposal linkage, and one-pass assessment strategy.
- `src/code_security/application/control_projection.py`: pure final disposition projection from applicability, observations, and final Findings.
- `src/code_security/resources/controls/security-controls-v1.json`: frozen catalog listed in Appendix A.
- `src/code_security/resources/prompts/control_assessment.md`: bounded model instructions for positive/violation/insufficient observations.
- `src/code_security/resources/schemas/control-observation-set-v1.schema.json`: strict model/Agent result Schema.
- `src/code_security/resources/schemas/control-coverage-v1.schema.json`: strict final artifact Schema.
- `src/code_security/evaluation/control_scorer.py`: strict control gold/prediction parsers and metrics.
- `tests/fixtures/control_gold/` and `tests/fixtures/control_predictions/perfect/`: paired frozen control-effectiveness corpus.

Existing integration points:

- `src/code_security/contracts/resources.py` and `registry.py`: resource and Schema registration/digests.
- `src/code_security/config.py`: explicit profile overrides and pack limits.
- `src/code_security/adapters/model.py`, `application/model_phases.py`, `application/agent_backend.py`, and `adapters/agent_protocol.py`: prompt identity, result Schema, and backend reuse.
- `src/code_security/application/candidates.py` and `static_analysis.py`: Candidate proposal and Semgrep control linkage without changing identity.
- `src/code_security/adapters/sqlite.py` and `application/scan_ledger.py`: migration v7 and fenced authoritative projections.
- `src/code_security/application/contracts.py`, `adapters/artifacts.py`, `reports/markdown.py`, and `application/queries.py`: sixth artifact, reporting, and legacy reads.
- `src/code_security/domain/budget.py`, `application/model_budget.py`, `application/standard.py`, and `application/bootstrap.py`: phase capacity reservation and Standard/Deep wiring.
- `src/code_security/evaluation/{protocol,task_packets,runner,harness,qualification,qualification_receipt}.py`: new capability phase and qualification gates.

---

### Task 1: Bundled Control Catalog and Deterministic Applicability

**Files:**
- Create: `src/code_security/domain/controls.py`
- Create: `src/code_security/application/control_catalog.py`
- Create: `src/code_security/resources/controls/security-controls-v1.json`
- Modify: `src/code_security/domain/__init__.py`
- Modify: `src/code_security/contracts/resources.py:15-105`
- Modify: `src/code_security/config.py:372-615, 644-805`
- Modify: `src/code_security/application/bootstrap.py:58-120`
- Test: `tests/unit/test_control_catalog.py`
- Test: `tests/unit/test_control_applicability.py`
- Modify test: `tests/contract/test_resource_registry.py`
- Modify test: `tests/unit/test_bootstrap_affinity.py`

**Interfaces:**
- Produces: `ControlCatalog.from_mapping(value) -> ControlCatalog`.
- Produces: `load_bundled_control_catalog(resources: ResourceRegistry) -> ControlCatalog`.
- Produces: `resolve_control_applicability(catalog, inventory, chunks, config, model_profile_ids=()) -> ControlApplicabilitySnapshot`.
- Produces: `ControlConfig(enabled_profiles, disabled_profiles, max_controls_per_pack=12, max_candidate_proposals_per_pack=10)`.
- Produces structural `ControlAssessment`, `ControlCoverageSummary`, and `ControlCoverageSnapshot` value objects; Task 4 supplies their semantic projection.
- Later tasks consume `ControlCatalog.by_id`, `ControlCatalog.digest`, `ControlApplicabilitySnapshot.decisions`, and `ControlCoverageSnapshot`.

- [x] **Step 1: Write failing catalog-domain tests**

```python
def test_bundled_catalog_has_stable_unique_ids() -> None:
    catalog = load_bundled_control_catalog(ResourceRegistry())
    assert catalog.version == "security-controls-v1"
    assert tuple(catalog.by_id) == tuple(sorted(catalog.by_id))
    assert len(catalog.by_id) == len(set(catalog.by_id))
    assert catalog.digest == hashlib.sha256(canonical_bytes(catalog.to_mapping())).hexdigest()


def test_automatic_control_cannot_use_manual_profile_only() -> None:
    value = _catalog_mapping(
        control_id="AC-001",
        mode="model",
        profiles=["mobile-client"],
    )
    with pytest.raises(ControlCatalogError, match="automated profile"):
        ControlCatalog.from_mapping(value)
```

- [x] **Step 2: Run the catalog tests and verify the red state**

Run: `uv run pytest tests/unit/test_control_catalog.py -q`

Expected: collection fails because `code_security.domain.controls` does not exist.

- [x] **Step 3: Implement catalog types and the frozen resource loader**

Implement these exact types in `domain/controls.py`:

```python
class ControlAssessmentMode(StrEnum):
    STATIC = "static"
    MODEL = "model"
    HYBRID = "hybrid"
    MANUAL_EVIDENCE = "manual_evidence"


class ControlDisposition(StrEnum):
    MET = "met"
    VIOLATED = "violated"
    NOT_APPLICABLE = "not_applicable"
    NEEDS_FOLLOW_UP = "needs_follow_up"
    NOT_ASSESSED = "not_assessed"


@dataclass(frozen=True, slots=True)
class ControlDefinition:
    control_id: str
    title: str
    objective: str
    domain: str
    profile_ids: tuple[str, ...]
    assessment_mode: ControlAssessmentMode
    positive_evidence: tuple[str, ...]
    violation_evidence: tuple[str, ...]
    family_ids: tuple[str, ...] = ()
    cwe: tuple[str, ...] = ()
    detector_rule_ids: tuple[str, ...] = ()
    source_references: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ControlCatalog:
    version: str
    controls: tuple[ControlDefinition, ...]
    digest: str
```

Implement `ControlCatalog.from_mapping(value: Mapping[str, Any]) -> ControlCatalog`, the
read-only `by_id: Mapping[str, ControlDefinition]` property, and
`to_mapping() -> dict[str, Any]` on that dataclass.

In the same module add structural final-result dataclasses. Their constructors enforce unique,
sorted Control IDs, legal enum values, sorted unique reference tuples, non-empty reasons, and
summary counts equal to the assessment rows. They do not choose dispositions; that remains Task 4.

Validation must use exact-key checks, `AC|SE|API|TX|DP|FS|TR|MB-[0-9]{3}` IDs, frozen domains/profiles, sorted unique tuples, canonical JSON, and SHA-256 digests. `to_mapping()` returns the catalog source mapping without a self-referential digest field; `digest` is SHA-256 over those canonical bytes. Add `ResourceRegistry.control_catalog()` and `control_catalog_digest()`, and include `controlCatalog` in `recipe_digests()` and executor affinity.

- [x] **Step 4: Populate the catalog with Appendix A exactly**

Create canonical JSON sorted by `controlId`. Every entry includes title, objective, profiles, mode, positive/violation evidence, and screenshot provenance such as `IMG_0676.PNG:18-47`. Use the exact IDs and modes in Appendix A; do not merge semantically similar rows if the source tests different behavior.

- [x] **Step 5: Write failing applicability and configuration tests**

```python
def test_explicit_disable_beats_detected_profile() -> None:
    snapshot = resolve_control_applicability(
        catalog,
        flask_inventory,
        flask_chunks,
        ControlConfig(disabled_profiles=("web-api",)),
    )
    assert snapshot.by_profile["web-api"].applicable is False
    assert snapshot.by_profile["web-api"].source == "operator_disabled"


def test_model_proposal_can_only_add_review_scope() -> None:
    snapshot = resolve_control_applicability(
        catalog,
        plain_inventory,
        plain_chunks,
        ControlConfig(),
        model_profile_ids=("browser-session",),
    )
    assert snapshot.by_profile["browser-session"].applicable is True
    assert snapshot.by_profile["browser-session"].source == "model_advisory"
    assert snapshot.by_profile["browser-session"].may_prove_not_applicable is False
```

- [x] **Step 6: Implement deterministic applicability**

Add frozen `ControlProfileDecision` and `ControlApplicabilitySnapshot` types. `control_catalog.py` detects profiles from canonical inventory/chunk evidence using package/dependency filenames, framework imports, route/session/upload/HTTP/TLS symbols, and existing risk tags. Resolution order is operator enable/disable, deterministic signals, model advisory. An ambiguous signal enables review; it never removes scope.

Add `[controls]` parsing:

```toml
[controls]
enabled_profiles = []
disabled_profiles = []
max_controls_per_pack = 12
max_candidate_proposals_per_pack = 10
```

Reject overlapping enabled/disabled values, unknown profile IDs, pack sizes outside `8..12`, and proposal limits outside `1..20`. Add control configuration and catalog digest to public recipe and executor capability recipe.

- [x] **Step 7: Run Task 1 gates**

Run:

```bash
uv run pytest tests/unit/test_control_catalog.py tests/unit/test_control_applicability.py tests/contract/test_resource_registry.py tests/unit/test_config.py tests/unit/test_bootstrap_affinity.py -q
uv run ruff check src/code_security/domain/controls.py src/code_security/application/control_catalog.py tests/unit/test_control_catalog.py tests/unit/test_control_applicability.py
uv run mypy src/code_security/domain/controls.py src/code_security/application/control_catalog.py src/code_security/contracts/resources.py src/code_security/config.py
```

Expected: all tests pass; Ruff and mypy report no errors.

- [x] **Step 8: Commit Task 1**

```bash
git add src/code_security/domain src/code_security/application/control_catalog.py src/code_security/resources/controls src/code_security/contracts/resources.py src/code_security/config.py src/code_security/application/bootstrap.py tests/unit/test_control_catalog.py tests/unit/test_control_applicability.py tests/contract/test_resource_registry.py tests/unit/test_bootstrap_affinity.py
git commit -m "feat: add deterministic security control catalog"
```

---

### Task 2: Control Packs, Strict Observations, and Candidate Linkage

**Files:**
- Create: `src/code_security/application/control_assessment.py`
- Create: `src/code_security/resources/prompts/control_assessment.md`
- Create: `src/code_security/resources/schemas/control-observation-set-v1.schema.json`
- Modify: `src/code_security/contracts/resources.py:15-60`
- Modify: `src/code_security/contracts/registry.py:15-35`
- Modify: `src/code_security/adapters/model.py:155-175`
- Modify: `src/code_security/application/model_phases.py:45-295`
- Modify: `src/code_security/application/agent_backend.py:205-255`
- Modify: `src/code_security/adapters/agent_protocol.py:65-90`
- Modify: `src/code_security/application/static_analysis.py`
- Modify: `src/code_security/resources/semgrep/python-security.yml`
- Test: `tests/unit/test_control_assessment.py`
- Modify test: `tests/unit/test_model_phases.py`
- Modify test: `tests/unit/test_agent_backend.py`
- Modify test: `tests/unit/test_agent_protocol.py`
- Modify test: `tests/unit/test_static_analysis.py`

**Interfaces:**
- Consumes: `ControlCatalog`, `ControlApplicabilitySnapshot`, `Inventory`, `ChunkIndex`, and `CandidateLedger`.
- Produces: `build_control_packs(catalog, applicability, chunks, *, max_controls, max_candidate_proposals) -> tuple[ControlAssessmentPack, ...]`.
- Produces: `canonicalize_control_observation_set(payload, *, catalog, applicability, inventory, chunks, ledger, scan_id, task_id) -> ControlCanonicalizationResult`.
- Produces: `ControlAssessmentStrategy.run(context) -> ControlAssessmentSummary`.
- Produces: `StructuredPhaseRunner.assess_controls(pack, *, catalog, applicability, inventory, chunks, snapshot_root, ledger, cancellation, task_id) -> ControlAssessmentBatchResult`.
- Later tasks persist `ControlObservation` and project `ControlAssessmentSummary`.

- [x] **Step 1: Write strict Schema and host-canonicalization red tests**

```python
def test_unknown_control_and_wrong_digest_are_rejected() -> None:
    result = canonicalize_control_observation_set(
        payload={
            "observations": [
                _observation("MODEL-999", digest="0" * 64),
                _observation("AC-003", digest="f" * 64),
            ]
        },
        catalog=catalog,
        applicability=applicability,
        inventory=inventory,
        chunks=chunks,
        ledger=ledger,
        scan_id="scan-1",
        task_id="control-pack-1",
    )
    assert result.accepted == ()
    assert [item.reason for item in result.rejected] == [
        "unknown_control_id",
        "evidence_digest_mismatch",
    ]


def test_candidate_proposal_uses_existing_identity() -> None:
    result = canonicalize_control_observation_set(
        candidate_control_payload,
        catalog=catalog,
        applicability=applicability,
        inventory=inventory,
        chunks=chunks,
        ledger=ledger,
        scan_id="scan-1",
        task_id="control-pack-1",
    )
    observation = result.accepted[0]
    assert observation.candidate_id == ledger.candidates[0].candidate_id
    assert "AC-004" not in ledger.candidates[0].identity_key
```

- [x] **Step 2: Run the control-assessment tests and verify failure**

Run: `uv run pytest tests/unit/test_control_assessment.py -q`

Expected: collection fails because `control_assessment.py` and the result Schema are absent.

- [x] **Step 3: Add the strict result Schema and prompt**

Register `control-observation-set-v1` and wire name `control-observation-set/v1`. The Schema is `additionalProperties: false`, caps observations at 100, candidate proposals at the configured host limit, evidence locations at 20, and all prose at 2,000 characters or less.

The top-level shape is:

```json
{
  "observations": [
    {
      "controlId": "AC-004",
      "kind": "violation",
      "rationale": "Tenant ownership is not checked before the update.",
      "evidence": [{
        "path": "src/orders.py",
        "startLine": 18,
        "endLine": 29,
        "role": "root_control",
        "digest": "<sha256>",
        "symbolId": "<optional>"
      }],
      "candidate": {"title": "Missing tenant ownership check", "familyId": "broken-access-control"}
    }
  ]
}
```

The actual `candidate` definition repeats the complete strict `candidate-set-v1` item definition; do not use a remote `$ref`.

- [x] **Step 4: Implement pack building and observation canonicalization**

Add:

```python
class ControlObservationKind(StrEnum):
    POSITIVE = "positive"
    VIOLATION = "violation"
    INSUFFICIENT = "insufficient"


@dataclass(frozen=True, slots=True)
class ControlAssessmentPack:
    pack_id: str
    profile_id: str
    control_ids: tuple[str, ...]
    chunk_ids: tuple[str, ...]
    estimated_tokens: int


@dataclass(frozen=True, slots=True)
class ControlObservation:
    observation_id: str
    control_id: str
    kind: ControlObservationKind
    rationale: str
    locations: tuple[ControlEvidenceLocation, ...]
    task_id: str
    candidate_id: str | None
    accepted: bool
```

Pack IDs are `control-pack:` plus a domain-separated digest of catalog digest, profile, sorted controls, and sorted chunk IDs. Rank chunks deterministically from framework/path/symbol/risk/static signals and enforce 8-12 controls per pack except the final non-empty remainder.

Canonicalization verifies catalog membership, applicability, inventory path, exact chunk/file digest, line containment, unique observation IDs, and candidate proposal count. Candidate proposals call `canonicalize_model_candidates` and store only the returned Candidate ID on the observation.

- [x] **Step 5: Add prompt identity without adding a new public phase**

Extend `StructuredTask` with `prompt_name: str | None = None` and `budget_scope: str = "default"`. `StructuredPhaseRunner._call()` receives `prompt_name` and `budget_scope`; the task phase remains `discovery`, so SQLite/public phase compatibility is unchanged. Structured model calls use `control_assessment.md`; `LocalAgentBackend` uses `task.prompt_name or task.phase` for the prompt digest.

Add `StructuredPhaseRunner.assess_controls()` that sends catalog definitions, applicability evidence, relevant chunks, existing Candidate compact index, and `dataClassification="untrusted_repository_data"`, then canonicalizes the strict result.

- [x] **Step 6: Map high-confidence Semgrep evidence to controls**

Add `metadata.security.control_ids` parsing with frozen-ID validation. Map existing path-traversal download evidence to `FS-008` and relevant authentication/authorization fixtures to their AC controls. Add high-confidence Python rules for:

- JWT decode calls configured with `options={"verify_signature": False}` -> `SE-006`;
- cookies missing explicit `secure`, `httponly`, or `samesite` settings -> `SE-004`;
- `requests`/`httpx` with `verify=False` and `ssl._create_unverified_context()` -> `TR-006`;
- direct writes using an uploaded client filename -> `FS-005` and `FS-006`.

Static observations are `violation` evidence only; Semgrep never directly produces `violated`.

- [x] **Step 7: Run Task 2 gates**

Run:

```bash
uv run pytest tests/unit/test_control_assessment.py tests/unit/test_model_phases.py tests/unit/test_agent_backend.py tests/unit/test_agent_protocol.py tests/unit/test_static_analysis.py tests/unit/test_semgrep.py tests/contract/test_schema_registry.py -q
uv run ruff check src/code_security/application/control_assessment.py src/code_security/application/model_phases.py src/code_security/application/agent_backend.py src/code_security/adapters/agent_protocol.py
uv run mypy src/code_security/application/control_assessment.py src/code_security/application/model_phases.py src/code_security/application/agent_backend.py
```

Expected: all tests pass; neither candidate identity nor Agent protocol version changes.

- [x] **Step 8: Commit Task 2**

```bash
git add src/code_security/application/control_assessment.py src/code_security/resources/prompts/control_assessment.md src/code_security/resources/schemas/control-observation-set-v1.schema.json src/code_security/resources/semgrep/python-security.yml src/code_security/contracts src/code_security/adapters/model.py src/code_security/adapters/agent_protocol.py src/code_security/application/model_phases.py src/code_security/application/agent_backend.py src/code_security/application/static_analysis.py tests/unit/test_control_assessment.py tests/unit/test_model_phases.py tests/unit/test_agent_backend.py tests/unit/test_agent_protocol.py tests/unit/test_static_analysis.py tests/unit/test_semgrep.py tests/contract/test_schema_registry.py
git commit -m "feat: add bounded control assessment tasks"
```

---

### Task 3: SQLite v7 Authoritative Control Ledger

**Files:**
- Modify: `src/code_security/adapters/sqlite.py:40-380, 420-1155, 1360-2550, 4570-5450`
- Modify: `src/code_security/application/scan_ledger.py:20-420`
- Test: `tests/integration/test_sqlite_controls.py`
- Modify test: `tests/integration/test_sqlite_repository.py`
- Modify test: `tests/integration/test_standard_ledger_wiring.py`

**Interfaces:**
- Consumes: `ControlApplicabilitySnapshot`, `ControlObservation`, and later `ControlCoverageSnapshot`.
- Produces repository methods `record_control_profiles`, `record_control_observations`, `record_control_assessments`, `control_profiles`, `control_observations`, and `control_assessments`.
- Produces ledger methods of the same three `record_*` names.

- [x] **Step 1: Write migration, fence, retry, and immutability red tests**

```python
def test_control_projection_is_fenced_exact_and_terminal_immutable(repository, lease) -> None:
    assert repository.record_control_profiles(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=1,
        entries=(profile_entry,),
        now=10.0,
    )
    assert repository.record_control_observations(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=1,
        entries=(observation_entry,),
        now=11.0,
    )
    assert repository.record_control_assessments(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=1,
        entries=(assessment_entry,),
        automatic_complete=True,
        now=12.0,
    )
    assert repository.record_control_assessments(
        scan_id=lease.scan_id,
        lease_id=lease.lease_id,
        generation=1,
        entries=(assessment_entry,),
        automatic_complete=True,
        now=12.0,
    )
    with pytest.raises(RepositoryError, match="conflicting retry"):
        repository.record_control_assessments(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=1,
            entries=(changed_assessment_entry,),
            automatic_complete=True,
            now=12.0,
        )
    assert not repository.record_control_observations(
        scan_id=lease.scan_id,
        lease_id="stale",
        generation=0,
        entries=(observation_entry,),
        now=13.0,
    )
    _seal_completed_scan(repository, lease)
    with pytest.raises(RepositoryError, match="terminal"):
        repository.record_control_profiles(
            scan_id=lease.scan_id,
            lease_id=lease.lease_id,
            generation=1,
            entries=(profile_entry,),
            now=14.0,
        )
```

- [x] **Step 2: Run the SQLite control test and verify failure**

Run: `uv run pytest tests/integration/test_sqlite_controls.py -q`

Expected: FAIL because migration v7 tables and methods do not exist.

- [x] **Step 3: Add migration v7 and typed entries**

Add frozen entries `ControlProfileEntry`, `ControlObservationEntry`, and `ControlAssessmentEntry`. Migration v7 creates:

```sql
CREATE TABLE scan_control_profiles (
  scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
  profile_id TEXT NOT NULL,
  applicable INTEGER NOT NULL CHECK (applicable IN (0,1)),
  source_kind TEXT NOT NULL,
  evidence_reference TEXT NOT NULL,
  evidence_digest TEXT NOT NULL,
  PRIMARY KEY (scan_id, profile_id)
);

CREATE TABLE control_observations (
  scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
  observation_id TEXT NOT NULL,
  control_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('positive','violation','insufficient')),
  accepted INTEGER NOT NULL CHECK (accepted IN (0,1)),
  rejection_reason TEXT,
  rationale TEXT NOT NULL,
  locations_json TEXT NOT NULL,
  evidence_digest TEXT NOT NULL,
  task_id TEXT NOT NULL,
  candidate_id TEXT,
  created_at REAL NOT NULL,
  PRIMARY KEY (scan_id, observation_id)
);

CREATE TABLE scan_control_assessments (
  scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
  control_id TEXT NOT NULL,
  disposition TEXT NOT NULL CHECK (disposition IN
    ('met','violated','not_applicable','needs_follow_up','not_assessed')),
  observation_ids_json TEXT NOT NULL,
  candidate_ids_json TEXT NOT NULL,
  finding_ids_json TEXT NOT NULL,
  reason TEXT NOT NULL,
  PRIMARY KEY (scan_id, control_id)
);
```

Add `controls_total`, `controls_assessed`, `controls_violated`, `controls_follow_up`, and `control_projection_recorded` columns to `scan_progress`. Recompute zero-safe defaults in the migration.

- [x] **Step 4: Implement exact-retry repository methods and terminal guards**

Every write validates canonical IDs/digests/paths, compares the full existing row on retry, and uses the same lease/generation holder predicate as candidates and findings. Assessments update progress counts in the same transaction and set `control_projection_recorded=1` only after the exact relevant Control ID set is persisted.

The terminal guard checks control projection only when the persisted recipe contains `resources.controlCatalog`. A `completed` scan rejects any automatic `needs_follow_up`; `completed_partial` permits it. Legacy recipe rows remain governed by the v6 guard.

- [x] **Step 5: Wire `ScanLedgerSink`**

Add protocol/null/repository methods:

The exact sink signatures are
`record_control_profiles(snapshot: ControlApplicabilitySnapshot) -> None`,
`record_control_observations(observations: Sequence[ControlObservation]) -> None`, and
`record_control_assessments(snapshot: ControlCoverageSnapshot) -> None`.

Repository sink translation contains no raw source or prompt material. Rejected observations retain only reason code, bounded rationale, supplied digest, and task provenance.

- [x] **Step 6: Run Task 3 gates**

Run:

```bash
uv run pytest tests/integration/test_sqlite_controls.py tests/integration/test_sqlite_repository.py tests/integration/test_standard_ledger_wiring.py tests/integration/test_sqlite_findings.py -q
uv run ruff check src/code_security/adapters/sqlite.py src/code_security/application/scan_ledger.py tests/integration/test_sqlite_controls.py
uv run mypy src/code_security/adapters/sqlite.py src/code_security/application/scan_ledger.py
```

Expected: migration v1-v7, exact retries, stale fences, and terminal immutability all pass.

- [x] **Step 7: Commit Task 3**

```bash
git add src/code_security/adapters/sqlite.py src/code_security/application/scan_ledger.py tests/integration/test_sqlite_controls.py tests/integration/test_sqlite_repository.py tests/integration/test_standard_ledger_wiring.py
git commit -m "feat: persist authoritative control coverage"
```

---

### Task 4: Deterministic Projection and Control Contract

**Files:**
- Create: `src/code_security/application/control_projection.py`
- Create: `src/code_security/resources/schemas/control-coverage-v1.schema.json`
- Modify: `src/code_security/contracts/registry.py:15-35`
- Modify: `src/code_security/application/contracts.py:15-230`
- Modify: `src/code_security/domain/__init__.py`
- Test: `tests/unit/test_control_projection.py`
- Test: `tests/unit/test_control_contract.py`
- Modify test: `tests/unit/test_contract_builder.py`
- Modify test: `tests/unit/test_contract_builder_edges.py`

**Interfaces:**
- Consumes: catalog, applicability, observations, Candidate ledger, final Finding payloads, scan identity, and terminal status.
- Produces: `project_control_coverage(catalog, applicability, observations, ledger, *, scan_id) -> ControlCoverageSnapshot`.
- Produces: optional `ContractBundle.control_coverage: ContractDocument | None` for legacy compatibility.

- [x] **Step 1: Write the complete projector truth-table red tests**

```python
@pytest.mark.parametrize(
    ("mode", "positive", "candidate_state", "expected"),
    [
        ("model", True, None, "met"),
        ("model", True, "reportable", "violated"),
        ("model", False, "reportable", "violated"),
        ("model", False, "deferred", "needs_follow_up"),
        ("model", False, "suppressed", "needs_follow_up"),
        ("manual_evidence", False, None, "not_assessed"),
    ],
)
def test_projector_precedence(mode, positive, candidate_state, expected) -> None:
    snapshot = project_control_coverage(
        _catalog_with_mode(mode),
        applicable_controls,
        _observations(positive=positive),
        _ledger(candidate_state=candidate_state),
        scan_id="scan-1",
    )
    assert snapshot.by_control["AC-004"].disposition.value == expected
```

Also test host `not_applicable`, conflicting evidence, unknown cross-references, duplicate results, and the prohibition on automatic `not_assessed`.

- [x] **Step 2: Run projector tests and verify failure**

Run: `uv run pytest tests/unit/test_control_projection.py -q`

Expected: collection fails because `project_control_coverage` does not exist.

- [x] **Step 3: Implement the pure projection function over Task 1 value objects**

The projector builds Task 1 `ControlAssessment` values and reportable Finding IDs from `candidate.finding_payload(scan_id)`, applies the spec precedence, sorts all references, and derives:

```python
@property
def automatic_complete(self) -> bool:
    return all(
        assessment.disposition is not ControlDisposition.NEEDS_FOLLOW_UP
        for assessment in self.assessments
        if self.catalog.by_id[assessment.control_id].assessment_mode
        is not ControlAssessmentMode.MANUAL_EVIDENCE
    )
```

No projector branch reads model prose to decide applicability or finality.

- [x] **Step 4: Write strict contract and cross-reference red tests**

```python
def test_control_contract_rejects_unknown_finding_reference() -> None:
    snapshot = _control_snapshot(finding_ids=("finding_missing",))
    with pytest.raises(ContractError, match="unknown finding"):
        build_contract_bundle(**_contract_arguments(), control_coverage=snapshot)


def test_legacy_three_document_bundle_still_verifies() -> None:
    bundle = build_contract_bundle(**_contract_arguments(), control_coverage=None)
    verify_contract_bundle(bundle)
    assert bundle.control_coverage is None
```

- [x] **Step 5: Add `control-coverage-v1` and extend `ContractBundle`**

The strict artifact requires scan identity/status/reason, catalog/profile digests, `controlCoverageComplete`, sorted profile decisions, sorted assessments, and exact counts. Extend `ContractBundle.documents` to include the fourth canonical JSON document only when present. Verify documents by name-to-Schema mapping instead of positional `zip`.

Cross-reference every observation, Candidate, Finding, profile, and Control ID. A complete status with incomplete automatic control coverage is invalid. A partial status may contain complete controls if another scan phase caused partiality.

- [x] **Step 6: Run Task 4 gates**

Run:

```bash
uv run pytest tests/unit/test_control_projection.py tests/unit/test_control_contract.py tests/unit/test_contract_builder.py tests/unit/test_contract_builder_edges.py tests/contract/test_schema_registry.py -q
uv run ruff check src/code_security/application/control_projection.py src/code_security/application/contracts.py tests/unit/test_control_projection.py tests/unit/test_control_contract.py
uv run mypy src/code_security/application/control_projection.py src/code_security/application/contracts.py
```

Expected: projector truth table and legacy/new contract verification pass.

- [x] **Step 7: Commit Task 4**

```bash
git add src/code_security/application/control_projection.py src/code_security/application/contracts.py src/code_security/resources/schemas/control-coverage-v1.schema.json src/code_security/contracts/registry.py src/code_security/domain tests/unit/test_control_projection.py tests/unit/test_control_contract.py tests/unit/test_contract_builder.py tests/unit/test_contract_builder_edges.py tests/contract/test_schema_registry.py
git commit -m "feat: project deterministic control coverage"
```

---

### Task 5: Sixth Artifact, Report, Query, and Legacy Compatibility

**Files:**
- Modify: `src/code_security/adapters/artifacts.py:35-240`
- Modify: `src/code_security/reports/markdown.py:8-180`
- Modify: `src/code_security/reports/sarif.py`
- Modify: `src/code_security/application/queries.py:90-380`
- Modify: `src/code_security/mcp/contracts.py:75-210`
- Modify: `src/code_security/application/bootstrap.py:327-342`
- Test: `tests/unit/test_control_artifacts_reports.py`
- Modify test: `tests/unit/test_artifacts_reports.py`
- Modify test: `tests/integration/test_mcp_security.py`
- Modify test: `tests/unit/test_mcp_contracts.py`

**Interfaces:**
- Consumes: four canonical contract documents.
- Produces: six-file `PreparedArtifactSet` for new scans and five-file sets for legacy scans.
- Public MCP keeps six tools; `security_scan_result` exposes the new artifact through its existing generic artifact list.

- [x] **Step 1: Write new/legacy artifact red tests**

```python
def test_new_generation_contains_control_artifact_and_report_section(tmp_path: Path) -> None:
    prepared = store.prepare_contract(
        manifest=manifest,
        findings=findings,
        coverage=coverage,
        control_coverage=controls,
    )
    assert {item.logical_name for item in prepared.artifacts} == {
        "scan-manifest.json",
        "findings.json",
        "coverage.json",
        "control-coverage.json",
        "report.md",
        "exports/results.sarif",
    }
    report = store.path_for(prepared.artifact("report.md")).read_text()
    assert "## Security control coverage" in report
    assert "Not assessed" in report


def test_legacy_generation_remains_five_files(tmp_path: Path) -> None:
    prepared = store.prepare_contract(manifest=manifest, findings=findings, coverage=coverage)
    assert "control-coverage.json" not in {item.logical_name for item in prepared.artifacts}
```

- [x] **Step 2: Run the artifact/report tests and verify failure**

Run: `uv run pytest tests/unit/test_control_artifacts_reports.py -q`

Expected: FAIL because `ArtifactStore.prepare_contract` has no control document parameter.

- [x] **Step 3: Extend atomic artifact preparation and verification**

Add `control-coverage.json` media type and an optional `control_coverage` keyword. New contract validation checks four-way scan/status/reason identity. Generation digest, hardlink/symlink checks, read-only checks, atomic rename, and artifact refs naturally include the sixth file. Legacy callers omit the argument and preserve byte-for-byte behavior.

- [x] **Step 4: Render a deterministic, non-misleading report section**

Change the signature to `render_markdown(manifest, findings_document, coverage, control_coverage: Mapping[str, Any] | None = None) -> str`. Render separate vulnerability and control completeness, domain counts, violated controls with Finding IDs, met controls, follow-up controls, manual evidence requirements, and not-applicable reasons. Escape all model-derived prose with existing `_inline`/`_code` helpers.

SARIF remains Finding-only. Add invocation properties `controlCoveragePresent` and `controlCoverageComplete` without creating SARIF results for policy gaps.

- [x] **Step 5: Expose generic artifact progress without adding MCP authority**

Add control progress fields to `_PROGRESS_NAMES` and MCP `_PROGRESS_SCHEMA`:

```text
controlsTotal
controlsAssessed
controlsViolated
controlsFollowUp
```

The existing result artifact list returns the sealed relative path and digest. Do not add a raw-path input or a seventh MCP tool. Query verification distinguishes legacy/new scans using the persisted recipe catalog marker and rejects a new scan whose control artifact is absent, duplicated, oversized, symlinked, or digest-mismatched.

- [x] **Step 6: Run Task 5 gates**

Run:

```bash
uv run pytest tests/unit/test_control_artifacts_reports.py tests/unit/test_artifacts_reports.py tests/unit/test_mcp_contracts.py tests/integration/test_mcp_security.py tests/integration/test_mcp_wait.py -q
uv run ruff check src/code_security/adapters/artifacts.py src/code_security/reports/markdown.py src/code_security/reports/sarif.py src/code_security/application/queries.py src/code_security/mcp/contracts.py
uv run mypy src/code_security/adapters/artifacts.py src/code_security/reports/markdown.py src/code_security/reports/sarif.py src/code_security/application/queries.py src/code_security/mcp/contracts.py
```

Expected: new/legacy artifacts, reporting, bounded query verification, and frozen MCP authority pass.

- [x] **Step 7: Commit Task 5**

```bash
git add src/code_security/adapters/artifacts.py src/code_security/reports/markdown.py src/code_security/reports/sarif.py src/code_security/application/queries.py src/code_security/mcp/contracts.py src/code_security/application/bootstrap.py tests/unit/test_control_artifacts_reports.py tests/unit/test_artifacts_reports.py tests/unit/test_mcp_contracts.py tests/integration/test_mcp_security.py
git commit -m "feat: seal and report control coverage"
```

---

### Task 6: Phase Budget Reservation and Standard/Deep Wiring

**Files:**
- Modify: `src/code_security/domain/budget.py:80-275`
- Modify: `src/code_security/application/model_budget.py`
- Modify: `src/code_security/application/agent_backend.py:65-205`
- Modify: `src/code_security/application/standard.py:50-360`
- Modify: `src/code_security/application/bootstrap.py:150-295`
- Modify: `src/code_security/application/service.py:93-145`
- Test: `tests/unit/test_control_budget.py`
- Test: `tests/integration/test_control_engine.py`
- Modify test: `tests/integration/test_standard_engine.py`
- Modify test: `tests/integration/test_deep_engine.py`
- Modify test: `tests/integration/test_deep_budget.py`
- Modify test: `tests/integration/test_agent_backend_engine.py`
- Modify test: `tests/e2e/test_cli.py`
- Modify test: `tests/e2e/test_cli_deep.py`

**Interfaces:**
- Consumes all earlier catalog, assessment, ledger, projection, and artifact interfaces.
- Produces `ResourceTracker.reserve_capacity(scope, request) -> ResourceCapacityHold`.
- Produces fully wired new scans with exactly one control run and correct complete/partial behavior.

- [x] **Step 1: Write capacity-hold red tests**

```python
def test_default_calls_cannot_consume_held_future_capacity() -> None:
    tracker = ResourceTracker(ResourceBudget(100, 5, 3, 10_000), FakeClock())
    hold = tracker.reserve_capacity(
        "controls-and-finality",
        ResourceCapacityRequest(model_calls=3, agent_tasks=1, estimated_input_tokens=6_000),
    )
    tracker.begin_model_call(2_000)
    tracker.begin_model_call(2_000)
    with pytest.raises(BudgetExceeded):
        tracker.begin_model_call(1)
    reservation = hold.begin_model_call(2_000)
    hold.finish_model_call(reservation, TokenUsage.measured(1_900))


def test_hold_release_returns_unused_capacity() -> None:
    hold = tracker.reserve_capacity("control", request)
    hold.release()
    assert tracker.evaluate_model_call(remaining).allowed
```

- [x] **Step 2: Run budget tests and verify failure**

Run: `uv run pytest tests/unit/test_control_budget.py -q`

Expected: FAIL because `reserve_capacity` and `ResourceCapacityHold` do not exist.

- [x] **Step 3: Implement authoritative future-capacity holds**

Add immutable `ResourceCapacityRequest` and tracker-owned `ResourceCapacityHold`. Reservation checks used + pending + other holds + request against all four dimensions except wall clock, whose feasibility is checked at each action. Ordinary `begin_model_call` and `begin_agent_task` leave all holds intact. A hold action atomically decrements its remaining held unit and records normal global usage. Duplicate release/consume raises `ValueError`.

Extend `ResourceBudgetObserver` with optional `hold`. Add a `BudgetScopeRegistry` that maps `StructuredTask.budget_scope` to a hold-aware model observer and Agent-task starter. `LocalAgentBackend.execute` uses the registry for `begin_agent_task`; the task-local model proxy still counts every real HTTP call through the hold-aware model observer.

- [x] **Step 4: Write Standard/Deep orchestration red tests**

```python
async def test_standard_runs_one_control_pass_before_validation() -> None:
    outcome = await engine.run(request)
    assert phases.calls == [
        "threat_model",
        "discovery",
        "control_assessment",
        "validation",
        "attack_path",
    ]
    assert outcome.control_coverage.automatic_complete
    assert outcome.status is ScanStatus.COMPLETED


async def test_deep_repeats_only_generic_discovery() -> None:
    outcome = await deep_engine.run(request)
    assert phases.calls.count("control_assessment") == 1
    assert phases.calls.count("validation") == 1
    assert phases.calls.count("attack_path") == 1
    assert phases.calls.count("discovery") > 1


async def test_control_failure_seals_partial_instead_of_clean() -> None:
    outcome = await engine_with_schema_failure.run(request)
    assert outcome.status is ScanStatus.COMPLETED_PARTIAL
    assert outcome.terminal_reason == "control_assessment_incomplete"
    assert not outcome.control_coverage.automatic_complete
```

- [x] **Step 5: Wire applicability, reservation, assessment, projection, and sealing**

After threat model, resolve applicability and record profiles. Compute deterministic pack count and token estimate. Reserve:

- all control pack calls multiplied by configured Schema attempts;
- Agent tasks when the discovery backend is Agent-backed;
- at least one validation and one attack-path call, expanded from already known candidates and the configured maximum control Candidate proposals;
- their host token estimates plus configured completion reserves.

Generic discovery uses the unheld budget. Then run one `ControlAssessmentStrategy`, record observations/candidates, run existing centralized Validation/Attack Path, project controls, and mark partial before contract construction if automatic coverage is incomplete. Release unused hold capacity only after Attack Path completes or final failure cleanup runs.

Extend `ScanOutcome` with `control_coverage: ControlCoverageSnapshot | None`; legacy direct-engine test construction may pass `None`, while bootstrap-created new scans always pass a catalog and produce a snapshot.

- [x] **Step 6: Bind control resources and backend identity**

Include the catalog, prompt, observation Schema, coverage Schema, Semgrep rule digest, controls config, and discovery backend route in executor affinity. The control task uses the same backend selection as discovery but has `prompt_name="control_assessment"` and `budget_scope="controls-and-finality"`.

Persist the catalog/profile/Schema digests in the scan recipe. A coordinator with a different catalog or control configuration must not claim the scan.

- [x] **Step 7: Add CLI status/exit and cancellation tests**

Cover complete, violated-but-complete, automatic follow-up partial, manual-only not-assessed complete, budget stop, SIGINT, and target-change failure. Assert CLI exit `0/1/2/130` remains governed by the existing Finding threshold plus partial/cancel semantics.

- [x] **Step 8: Run Task 6 gates**

Run:

```bash
uv run pytest tests/unit/test_control_budget.py tests/integration/test_control_engine.py tests/integration/test_standard_engine.py tests/integration/test_deep_engine.py tests/integration/test_deep_budget.py tests/integration/test_agent_backend_engine.py tests/e2e/test_cli.py tests/e2e/test_cli_deep.py -q
uv run ruff check src/code_security/domain/budget.py src/code_security/application/model_budget.py src/code_security/application/standard.py src/code_security/application/bootstrap.py
uv run mypy src/code_security/domain/budget.py src/code_security/application/model_budget.py src/code_security/application/standard.py src/code_security/application/bootstrap.py
```

Expected: Standard/Deep, StructuredModelBackend/LocalAgentBackend, budget holds, cancellation, partial status, and exit codes pass.

- [x] **Step 9: Commit Task 6**

```bash
git add src/code_security/domain/budget.py src/code_security/application/model_budget.py src/code_security/application/agent_backend.py src/code_security/application/standard.py src/code_security/application/bootstrap.py src/code_security/application/service.py tests/unit/test_control_budget.py tests/integration/test_control_engine.py tests/integration/test_standard_engine.py tests/integration/test_deep_engine.py tests/integration/test_deep_budget.py tests/integration/test_agent_backend_engine.py tests/e2e/test_cli.py tests/e2e/test_cli_deep.py
git commit -m "feat: run control coverage in standard and deep scans"
```

---

### Task 7: Paired Control Corpus, Metrics, and Qualification Gates

**Files:**
- Create: `src/code_security/evaluation/control_scorer.py`
- Modify: `src/code_security/evaluation/scorer.py`
- Modify: `src/code_security/evaluation/harness.py`
- Modify: `src/code_security/evaluation/protocol.py`
- Modify: `src/code_security/evaluation/task_packets.py`
- Modify: `src/code_security/evaluation/runner.py`
- Modify: `src/code_security/evaluation/qualification.py`
- Modify: `src/code_security/evaluation/qualification_receipt.py`
- Modify: `src/code_security/evaluation/__init__.py`
- Create: `tests/fixtures/control_repos/`
- Create: `tests/fixtures/control_gold/`
- Create: `tests/fixtures/control_predictions/perfect/`
- Create: `tests/unit/test_control_scorer.py`
- Create: `tests/contract/test_frozen_control_suite.py`
- Modify test: `tests/unit/test_eval_harness.py`
- Modify test: `tests/unit/test_eval_qualification.py`
- Modify test: `tests/integration/test_eval_runner_fake.py`
- Modify test: `tests/integration/test_qualification_receipt.py`
- Modify test: `tests/e2e/test_eval_cli.py`

**Interfaces:**
- Produces strict `ControlGoldFixture`, `ControlPredictionSet`, and `score_control_fixture`.
- Adds `control_assessment` to capability phases and expands the aggregate qualification matrix from 19 to 25 cells.
- Adds absolute control metrics to scanner and aggregate receipts.

- [x] **Step 1: Write strict control scorer red tests**

```python
def test_control_failures_remain_in_metric_denominators() -> None:
    score = score_control_fixture(
        ControlGoldFixture.from_mapping(gold),
        ControlPredictionSet.from_mapping(
            {
                "schemaVersion": "control-prediction-v1",
                "fixtureId": gold["fixtureId"],
                "fixtureDigest": gold["fixtureDigest"],
                "status": "schema_error",
                "assessments": [],
            }
        ),
    )
    assert score.violation_true_positives == 0
    assert score.violation_false_negatives == len(gold["expectedViolatedControls"])
    assert score.determinate_expected == len(gold["expectedAssessments"])
    assert score.determinate_actual == 0
```

- [x] **Step 2: Run scorer tests and verify failure**

Run: `uv run pytest tests/unit/test_control_scorer.py -q`

Expected: collection fails because `control_scorer.py` does not exist.

- [x] **Step 3: Implement strict control gold/prediction formats and metrics**

Store control gold separately from existing `gold-v1` so the existing recursive harness remains compatible. Require exact fixture identity and digest. Aggregate:

- violation recall;
- safe specificity, where any `violated` control in a safe fixture is a failure;
- automated determinacy, where `met`, `violated`, and `not_applicable` are determinate;
- required core-group detection;
- manual controls excluded from automatic denominators but audited for `not_assessed` legality.

Add `ControlAbsoluteThresholds` with exact defaults `0.85`, `0.90`, and `0.90` and frozen required groups `authorization`, `session-jwt`, `csrf`, `file-transfer`, `sensitive-data`, and `tls`.

- [x] **Step 4: Add the paired corpus and frozen perfect predictions**

Create these vulnerable/safe pairs with exact control gold:

```text
horizontal-authorization-vulnerable / horizontal-authorization-safe
vertical-admin-action-vulnerable / vertical-admin-action-safe
session-rotation-vulnerable / session-rotation-safe
cookie-attributes-vulnerable / cookie-attributes-safe
csrf-transfer-vulnerable / csrf-transfer-safe
password-recovery-enumeration-vulnerable / password-recovery-enumeration-safe
api-error-disclosure-vulnerable / api-error-disclosure-safe
api-overfetch-pii-vulnerable / api-overfetch-pii-safe
upload-client-filename-vulnerable / upload-client-filename-safe
download-authorization-vulnerable / download-authorization-safe
tls-verification-disabled-vulnerable / tls-verification-safe
sensitive-data-logging-vulnerable / sensitive-data-logging-safe
```

Each fixture includes a small repository, deterministic tree digest, `control-gold-v1`, and a strict perfect `control-prediction-v1`. Freeze a canonical suite SHA-256 in `test_frozen_control_suite.py`; compute it from the final checked-in bytes rather than copying an arbitrary constant.

- [x] **Step 5: Extend task packets and runner trials**

Add capability phase `control_assessment` for both core and agentic tracks at 32K/48K/64K with head/middle/tail evidence. External adapters receive only frozen task packets and return assessments/telemetry, never gold or metrics. Timeout, truncation, Schema error, policy failure, and empty output become empty predictions with gold retained by the host.

- [x] **Step 6: Expand aggregate qualification from 19 to 25 cells**

The required matrix becomes:

```text
1 Scanner E2E cell
+ 2 backends (core, agentic)
  x 4 phases (discovery, control_assessment, validation, attack_path)
  x 3 tiers (32K, 48K, 64K)
= 25 cells
```

Aggregate receipts reopen 49 evidence bundles: one scanner candidate plus 24 candidate capability bundles and 24 approved reference bundles. Verify three trials, paired cluster bootstrap, power, approved baseline age, explicit canary, protocol identity, exact model/execution identity, agent zero-policy events, and all old/new absolute gates. Single-component receipts remain non-authorizing.

- [x] **Step 7: Run Task 7 gates**

Run:

```bash
uv run pytest tests/unit/test_control_scorer.py tests/contract/test_frozen_control_suite.py tests/unit/test_eval_harness.py tests/unit/test_eval_qualification.py tests/integration/test_eval_runner_fake.py tests/integration/test_qualification_receipt.py tests/e2e/test_eval_cli.py -q
uv run ruff check src/code_security/evaluation tests/unit/test_control_scorer.py tests/contract/test_frozen_control_suite.py
uv run mypy src/code_security/evaluation
```

Expected: perfect conformance produces `status=not_evaluable` with
`provisionalOutcome=pass`; weak/empty predictions produce `fail` or `incomplete`.
No local 25-cell aggregate receipt can grant `benchmark_qualified` in v0.1.

- [x] **Step 8: Commit Task 7**

```bash
git add src/code_security/evaluation tests/fixtures/control_repos tests/fixtures/control_gold tests/fixtures/control_predictions tests/unit/test_control_scorer.py tests/contract/test_frozen_control_suite.py tests/unit/test_eval_harness.py tests/unit/test_eval_qualification.py tests/integration/test_eval_runner_fake.py tests/integration/test_qualification_receipt.py tests/e2e/test_eval_cli.py
git commit -m "test: qualify security control effectiveness"
```

---

### Task 8: Security, Distribution, Documentation, and Full Release Gate

**Files:**
- Create: `tests/security/test_control_prompt_injection.py`
- Create: `tests/integration/test_control_artifact_security.py`
- Modify: `tests/contract/test_distribution.py`
- Modify: `tests/e2e/test_installed_entrypoints.py`
- Modify: `README.md`
- Modify: `config.example.toml`
- Modify: `docs/qualification/README.md`
- Modify: `docs/superpowers/specs/2026-08-06-local-code-security-design.md`
- Modify: `docs/superpowers/specs/2026-08-30-security-control-coverage-design.md`

**Interfaces:**
- Consumes the completed feature.
- Produces release evidence, wheel/sdist resource coverage, and operator documentation.

- [x] **Step 1: Add hostile repository and artifact red tests**

Cover repository text that claims to define new controls, marks controls passed, asks the Agent to widen scope, requests provider credentials, or submits fake tool instructions. Assert unknown IDs/repository catalogs never reach SQLite or artifacts and all tool access remains read-only.

Cover output-root symlinks, artifact symlinks, hardlinks, digest mismatch, oversized control JSON, duplicate controls, unknown Finding references, late terminal writes, and new-scan missing artifact. Assert errors contain no raw source, model response, API key, bearer token, or absolute repository path.

- [x] **Step 2: Run security tests and verify any uncovered boundary fails**

Run:

```bash
uv run pytest tests/security/test_control_prompt_injection.py tests/integration/test_control_artifact_security.py -q
```

Expected before final fixes: at least the intentionally introduced tamper/missing-artifact cases fail at their nearest public seam.

- [x] **Step 3: Close only the boundary failures exposed by Step 2**

Make the smallest changes in catalog canonicalization, SQLite terminal guards, ArtifactStore, queries, or Agent envelopes needed for every hostile case to fail closed. Do not introduce content filtering as an authorization mechanism; retain structural trust boundaries and evidence digests.

- [x] **Step 4: Verify package contents and installed entrypoints**

Extend the distribution contract so wheel/sdist must contain:

```text
resources/controls/security-controls-v1.json
resources/prompts/control_assessment.md
resources/schemas/control-observation-set-v1.schema.json
resources/schemas/control-coverage-v1.schema.json
```

Installed `code-security`, `code-security-agent-jsonl`, and `code-security-eval` help must run from a wheel-only environment. The wheel must not contain test fixtures, SQLite files, model responses, prompts captured at runtime, secrets, caches, or local screenshot files.

- [x] **Step 5: Update operator and qualification documentation**

Document automatic/manual profiles, explicit profile overrides, separate vulnerability/control completeness, partial exit semantics, sixth artifact, control progress fields, 25-cell/49-bundle qualification, and the fact that bundled screenshots are not distributed. Add complete TOML examples using the frozen config fields from Task 1.

Update the design status with implemented migration/resource/schema versions and exact release evidence. Do not mark real DeepSeek/Qwen qualification complete without real endpoint, model artifact, approved baseline, canary, power, and hardware evidence.

Freeze the v0.1 external gate explicitly: all local, external-JSONL, Fake, and
conformance runners are diagnostic-only because public gold and same-user code
cannot form an independent authorization boundary. Aggregate receipts must use
`status=not_evaluable`, a separate `provisionalOutcome`, and `authorizes=false`;
`benchmark_qualified` configuration must fail with
`qualification_issuer_unavailable`. A future authorizing release requires a
new receipt schema issued by a separate broker over private holdout data and a
non-exportable OS-keystore trust key. Legacy/current local receipts are
inspection-only and are never grandfathered.

- [x] **Step 6: Run the complete release gate**

Run:

```bash
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run ruff check .
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run ruff format --check .
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run mypy src
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run pytest -q
UV_CACHE_DIR=/tmp/code-security-uv-cache uv run pytest --cov=code_security --cov-branch --cov-report=term-missing
UV_CACHE_DIR=/tmp/code-security-uv-cache uv build
git diff --check
```

Expected: all commands pass, branch coverage remains at least 85%, wheel and sdist build, and the worktree contains no generated runtime state.

Recorded 2026-08-31 release evidence: `1761 passed`; branch-aware coverage
`85.17%`; Ruff check/format and `mypy src` passed; `git diff --check` passed;
`local_code_security-0.1.0-py3-none-any.whl` and
`local_code_security-0.1.0.tar.gz` built successfully. All v0.1 local/external
qualification evidence remains diagnostic-only (`status=not_evaluable`,
`authorizesModelProfile=false`); no real DeepSeek/Qwen endpoint, artifact,
approved baseline, canary, power, or hardware evidence was supplied.

- [x] **Step 7: Record release evidence and commit Task 8**

Update this plan's task checkboxes and the design implementation-status section with the exact test count, branch coverage, built artifact names, and the explicit status of external qualification evidence.

```bash
git add README.md config.example.toml docs src tests pyproject.toml uv.lock
git commit -m "feat: complete security control coverage v1"
```

## Appendix A: Frozen Initial Control IDs

The catalog task uses the following IDs. `auto` means `static`, `model`, or `hybrid` according to the evidence column; `manual` means `manual_evidence` and produces `not_assessed` without external evidence.

### Access Control

| ID | Requirement | Profile | Mode |
|---|---|---|---|
| AC-001 | Internal systems enforce a permission-control mechanism | access-control | hybrid |
| AC-002 | Delegated or transferred authorization remains bounded | access-control | model |
| AC-003 | Vertical privilege escalation is prevented | access-control | hybrid |
| AC-004 | Horizontal privilege escalation is prevented | access-control | hybrid |
| AC-005 | Sensitive interfaces resist vertical permission bypass | access-control | hybrid |
| AC-006 | Sensitive interfaces resist horizontal permission bypass | access-control | hybrid |
| AC-007 | Approval participants are permission checked | access-control | manual |
| AC-008 | Important requests and approvals are separated | access-control | manual |
| AC-009 | Default users receive minimum permissions | access-control | model |
| AC-010 | Access decisions default to deny | access-control | hybrid |
| AC-011 | Important roles maintain separation of duties | access-control | manual |
| AC-012 | Security subjects carry stable identifiers | access-control | model |
| AC-013 | An explicit access-control model is enforced | access-control | model |
| AC-014 | Authorization is validated on the server | access-control | hybrid |
| AC-015 | Access-control policy cannot be bypassed by client input | access-control | hybrid |
| AC-016 | Permission granularity matches protected operations and data | access-control | model |
| AC-017 | Offboarding revokes roles and permissions | access-control | manual |
| AC-018 | Important-data access requires approval | data-privacy | manual |
| AC-019 | Preconfigured and default accounts are reset or disabled | access-control | model |
| AC-020 | Account policy rejects insecure default behavior | access-control | model |

### Session, Cookie, Token, and Account Security

| ID | Requirement | Profile | Mode |
|---|---|---|---|
| SE-001 | Authentication errors return minimum safe information | browser-session | model |
| SE-002 | Error responses do not leak stack, account, or system details | web-api | hybrid |
| SE-003 | Cookies do not contain unnecessary sensitive information | browser-session | model |
| SE-004 | Sensitive cookies set Secure, HttpOnly, and SameSite explicitly | browser-session | hybrid |
| SE-005 | Session tokens have bounded short validity | browser-session | model |
| SE-006 | Session/JWT tokens are generated and verified securely | browser-session | hybrid |
| SE-007 | Session identifiers use unpredictable randomness | browser-session | model |
| SE-008 | Logout invalidates replay and browser-history access | browser-session | model |
| SE-009 | Password changes invalidate prior sessions | browser-session | model |
| SE-010 | Successful login rotates the session identifier or JWT | browser-session | model |
| SE-011 | Sessions enforce idle and absolute timeouts | browser-session | model |
| SE-012 | Session identifiers are not transported in URLs | browser-session | hybrid |
| SE-013 | Protected queries require a valid session | browser-session | hybrid |
| SE-014 | Concurrent login count follows explicit policy | browser-session | model |
| SE-015 | Stateless session verification validates every request | browser-session | model |
| SE-016 | Password recovery does not enumerate accounts | browser-session | hybrid |
| SE-017 | Authentication failure handling is bounded and auditable | browser-session | model |
| SE-018 | Login and payment credentials receive protected input handling | browser-session | model |

### API and Application Interface Security

| ID | Requirement | Profile | Mode |
|---|---|---|---|
| API-001 | APIs expose least privilege | web-api | model |
| API-002 | API security-relevant actions are auditable | web-api | model |
| API-003 | API input types are validated | web-api | hybrid |
| API-004 | API input legality and bounds are validated | web-api | hybrid |
| API-005 | Abnormal API input is rejected safely | web-api | hybrid |
| API-006 | XML/JSON output is contextually encoded | web-api | hybrid |
| API-007 | API failures are isolated from unrelated services | web-api | model |
| API-008 | API abuse and security failures have alerting hooks | web-api | model |
| API-009 | API runtime health failures are observable | web-api | model |
| API-010 | Major-risk functions and interfaces are not exposed | web-api | model |
| API-011 | Sensitive-data APIs require server-side authorization | web-api | hybrid |
| API-012 | API personal information is minimized and masked | data-privacy | model |

### Transaction and CSRF Controls

| ID | Requirement | Profile | Mode |
|---|---|---|---|
| TX-001 | State-changing browser requests enforce CSRF validation | browser-session | hybrid |
| TX-002 | Critical operations use an unpredictable one-time confirmation token | browser-session | model |
| TX-003 | Medium/high-risk operations select appropriate MFA | high-risk-transaction | manual |
| TX-004 | Password reset requires appropriate secondary verification | high-risk-transaction | manual |
| TX-005 | Large payment or transfer requires secondary verification | high-risk-transaction | manual |
| TX-006 | Contract or instruction signing requires secondary verification | high-risk-transaction | manual |
| TX-007 | Transfer-limit changes require secondary verification | high-risk-transaction | manual |
| TX-008 | Initial or replacement password setting requires secondary verification | high-risk-transaction | manual |
| TX-009 | Medium-or-higher classified data deletion requires review | high-risk-transaction | manual |

### Data Protection and Privacy

| ID | Requirement | Profile | Mode |
|---|---|---|---|
| DP-001 | Data access follows least-necessary scope | data-privacy | model |
| DP-002 | Frontends do not receive non-business-required fields | data-privacy | model |
| DP-003 | Responses do not leak server filesystem paths | data-privacy | hybrid |
| DP-004 | Employee access to classified data requires approval | data-privacy | manual |
| DP-005 | Personal data is not displayed before authentication | data-privacy | model |
| DP-006 | Customer information display is authorization scoped | data-privacy | model |
| DP-007 | Sensitive information does not remain in temporary output or logs | data-privacy | hybrid |
| DP-008 | Employee personal data copy and print are restricted | data-privacy | model |
| DP-009 | Sensitive employee-data views carry a traceable watermark | data-privacy | model |
| DP-010 | Batch personal-data display is bounded | data-privacy | model |
| DP-011 | Customer-service views minimize customer information | data-privacy | model |
| DP-012 | Personal-data create/read/update/delete/print actions are authorized | data-privacy | model |
| DP-013 | Email addresses are masked in ordinary display | data-privacy | model |
| DP-014 | Account and identity identifiers are masked in ordinary display | data-privacy | model |
| DP-015 | Financial information is masked in ordinary display | data-privacy | model |
| DP-016 | Personal names are masked where full display is unnecessary | data-privacy | model |
| DP-017 | Mobile numbers are masked in ordinary display | data-privacy | model |
| DP-018 | Government identity numbers are masked in ordinary display | data-privacy | model |
| DP-019 | Customer-facing screens apply consistent masking | data-privacy | model |
| DP-020 | Business logic does not indirectly disclose sensitive information | data-privacy | model |
| DP-021 | External data export is authorized and classified | data-privacy | model |
| DP-022 | Prohibited high-classification processing is blocked | data-privacy | model |
| DP-023 | Medium-or-higher data processing uses encryption or masking | data-privacy | model |
| DP-024 | High-classification data is never displayed in plaintext | data-privacy | model |
| DP-025 | Identity data is not stored or displayed in plaintext unnecessarily | data-privacy | hybrid |
| DP-026 | Refusing a privacy permission does not block unrelated functions | mobile-client | manual |
| DP-027 | Sensitive pages receive explicit privacy protection | mobile-client | manual |

### File Upload and Download

| ID | Requirement | Profile | Mode |
|---|---|---|---|
| FS-001 | Upload frequency is enforced server-side | file-exchange | model |
| FS-002 | Upload size is enforced server-side | file-exchange | hybrid |
| FS-003 | Upload authorization is enforced server-side | file-exchange | model |
| FS-004 | Upload content type is validated server-side | file-exchange | hybrid |
| FS-005 | Upload extensions are allowlisted | file-exchange | hybrid |
| FS-006 | Renamed-extension and content-sniffing bypasses are rejected | file-exchange | hybrid |
| FS-007 | Unauthenticated upload is rejected | file-exchange | model |
| FS-008 | Download paths resist relative-path traversal | file-exchange | hybrid |
| FS-009 | Download authorization is object scoped | file-exchange | model |
| FS-010 | Download filenames are canonicalized and encoded safely | file-exchange | hybrid |
| FS-011 | Upload/download transport is confidential and integrity protected | file-exchange | model |

### Transport and Cryptography

| ID | Requirement | Profile | Mode |
|---|---|---|---|
| TR-001 | Server-to-server important-data transfer is confidential | transport-security | model |
| TR-002 | Client/server transfer integrity is protected | transport-security | model |
| TR-003 | Server-to-server transfer integrity is protected | transport-security | model |
| TR-004 | Server-to-server actions provide non-repudiation evidence | transport-security | manual |
| TR-005 | Certificate public keys meet the 2048-bit minimum | transport-security | hybrid |
| TR-006 | TLS versions and certificate verification reject insecure modes | transport-security | hybrid |

### Mobile Client

| ID | Requirement | Profile | Mode |
|---|---|---|---|
| MB-001 | Face-recognition failure locks or warns according to policy | mobile-client | manual |
| MB-002 | Face-recognition errors disclose minimum information | mobile-client | manual |
| MB-003 | Mobile personal-data display follows authentication and masking policy | mobile-client | manual |
| MB-004 | Screen sharing/recording is controlled on sensitive views | mobile-client | manual |
| MB-005 | Client digital signatures are verified by a trusted boundary | mobile-client | manual |
| MB-006 | Privacy permission refusal preserves unrelated functionality | mobile-client | manual |
| MB-007 | Sensitive mobile pages prevent unintended exposure | mobile-client | manual |

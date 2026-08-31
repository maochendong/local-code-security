# Security Control Coverage v1 Design

**Date:** 2026-08-30

**Status:** Implemented in v0.1; full offline release gate passed

**Baseline:** Local Code Security v0.1 at `357d9a6`

## Implementation status

The local implementation uses SQLite migration `m8-marker-aware-control-artifacts`
(following the additive `m7-authoritative-control-coverage` tables), catalog resource
`security-controls-v1`, observation Schema `control-observation-set-v1`, and sealed
artifact Schema `control-coverage-v1`. New scans carrying the `controlCatalog` recipe
marker seal six artifacts; legacy five-artifact scans remain readable.

The 2026-08-31 release evidence is `1761 passed`, branch-aware coverage `85.17%`,
Ruff check and format check clean, `mypy src` clean across 79 source files, and successful
builds of `local_code_security-0.1.0-py3-none-any.whl` and
`local_code_security-0.1.0.tar.gz`. Distribution contracts verify the wheel-only
entrypoints, exact package/resource allow-list, and absence of runtime captures, caches,
tests, screenshots, local databases, and key material. There is no real DeepSeek or Qwen
qualification in v0.1: no
real endpoint/model artifact, approved baseline, canary, power, or hardware evidence has
been supplied. Local, external-JSONL, Fake, and conformance receipts remain
`status=not_evaluable`, use a separate `provisionalOutcome`, and have `authorizes=false`.
`benchmark_qualified` fails with `qualification_issuer_unavailable`; legacy local receipts
are inspection-only and are never grandfathered. An authorizing future release requires a
new broker-issued receipt schema over private holdout data and a non-exportable OS-keystore
trust key.

## 1. Purpose

The scanner currently produces evidence-backed vulnerability findings and deterministic
coverage over thirteen risk surfaces. It does not yet represent many security requirements
that are expressed as controls rather than vulnerability families, including session
management, CSRF, data minimization, upload policy, operational auditability, or manual
approval requirements.

This design adds a separate, deterministic security-control coverage layer without changing
the identity or meaning of existing vulnerability candidates, findings, or `coverage.json`.
It is derived from the supplied security-requirement screenshots, which are incomplete source
evidence rather than an exhaustive copy of the originating control spreadsheet.

The design preserves the foundational boundary:

- models and Agents provide bounded security judgments and evidence;
- the host owns the catalog, applicability, state transitions, persistence, cross-references,
  completeness, and artifact rendering;
- repository content remains untrusted evidence and cannot create controls or authorize state.

## 2. Scope

### 2.1 Included

The bundled catalog includes every requirement that can be reliably identified in the supplied
screenshots. The following profiles receive automated code-oriented assessment in v1:

1. `web-api`
2. `browser-session`
3. `file-exchange`
4. `data-privacy`
5. `transport-security`
6. `access-control`

The following profiles are cataloged but use `manual_evidence` in v1:

1. `mobile-client`
2. `high-risk-transaction` controls that require business approval or external transaction
   evidence
3. organizational separation-of-duty and offboarding controls
4. server-to-server non-repudiation controls

The implementation includes a bundled catalog, applicability resolution, bounded assessment
tasks, SQLite persistence, deterministic projection, a sealed control-coverage artifact,
report rendering, paired fixtures, and qualification gates.

### 2.2 Excluded

- A user-defined policy language or OPA/Rego integration.
- Runtime collection from deployed applications, browsers, mobile devices, identity providers,
  approval systems, SIEM systems, or TLS endpoints.
- An interactive or external manual-evidence ingestion API. In v1, `manual_evidence` controls
  remain visible as `not_assessed` unless they are deterministically `not_applicable`.
- Treating absence of a vulnerability finding as proof that a control is met.
- Changing Candidate strong keys, Finding fingerprints, JSONL Agent protocol lifecycle, or the
  meaning of the existing thirteen vulnerability risk surfaces.
- Allowing a model to create control IDs, finalize applicability, or submit a final control
  disposition.

## 3. Chosen Architecture

### 3.1 Two independent but cross-referenced layers

The existing vulnerability pipeline remains authoritative for vulnerabilities:

```text
Vulnerability Taxonomy
  -> Candidate Discovery
  -> Validation
  -> Attack Path
  -> findings.json + coverage.json
```

A separate control layer is added:

```text
Security Control Catalog
  -> Applicability Profiles
  -> Control Assessment Tasks
  -> Host Projection against final Findings
  -> control-coverage.json
```

The two layers cross-reference by stable Control ID and Finding ID. Control IDs are metadata on
observations and candidates; they do not participate in Candidate identity or Finding
fingerprints. A catalog revision therefore cannot change the identity of an otherwise identical
vulnerability.

### 3.2 Rejected alternatives

**Expand the current vulnerability taxonomy.** This is superficially smaller but incorrectly
models approval, privacy, monitoring, mobile, and lifecycle requirements as vulnerability
families. It also changes the meaning of the exact thirteen-surface coverage contract.

**Adopt a policy engine immediately.** A policy engine may become useful for organization-owned
rules, but it does not eliminate the need for a catalog, applicability evidence, model schemas,
and host projection. It adds an unnecessary language and runtime in v1.

## 4. Control Catalog

### 4.1 Resource and identity

The host ships a canonical `security-controls-v1.json` resource. Its canonical SHA-256 digest is
included in the execution recipe and executor-affinity material. Each control has:

- `controlId`: stable, unique, domain-prefixed identifier;
- `title` and concise `objective`;
- `domain`: one of the frozen control domains;
- `profileIds`: one or more frozen applicability profiles;
- `assessmentMode`: `static`, `model`, `hybrid`, or `manual_evidence`;
- `evidenceRequirements`: bounded positive and violation evidence definitions;
- optional CWE and vulnerability-family mappings;
- optional deterministic detector rule IDs;
- `sourceReferences`: screenshot-oriented provenance without embedding the source image itself.

Initial ID domains are:

- `AC-*`: access control and authorization;
- `SE-*`: session, cookie, token, and account security;
- `API-*`: API input, output, failure, audit, and monitoring controls;
- `TX-*`: CSRF, high-risk transaction, MFA, and approval controls;
- `DP-*`: data minimization, masking, display, export, deletion, and privacy;
- `FS-*`: file upload and download;
- `TR-*`: transport integrity, confidentiality, certificates, and cryptography;
- `MB-*`: mobile-client security.

Catalog validation rejects duplicate or unsorted IDs, unknown domains/profiles/modes, empty
evidence requirements, invalid mappings, and any automatic control that is not assigned to one
of the six automated profiles.

### 4.2 Applicability profiles

`ApplicabilityResolver` determines profile and control applicability from three sources in this
strict order:

1. explicit operator configuration;
2. host-verified inventory or framework signals;
3. model-proposed signals, which may only add a review question.

Only the first two sources may establish `not_applicable`. Model proposals are advisory and
cannot narrow scope. Every applicability decision stores its source, compact evidence reference,
and digest.

Profile detection is conservative. Ambiguity makes a profile applicable or marks its controls
for follow-up; it never silently removes controls. Operators may explicitly enable or disable a
profile, but an explicit disable is recorded in the scan recipe and artifact.

## 5. Assessment Data Flow

### 5.1 Scan sequence

The scan sequence becomes:

1. deterministic inventory and chunk index;
2. threat model and host applicability resolution;
3. Semgrep candidate ingestion;
4. generic Standard or Deep discovery;
5. one concentrated control-assessment run for all applicable profiles;
6. merge control candidate proposals into the canonical Candidate ledger;
7. one concentrated Validation and Attack Path run over all candidates;
8. deterministic control projection;
9. contract construction and atomic artifact sealing.

Deep Scan continues to repeat only generic vulnerability discovery. Inventory, threat model,
Semgrep, control assessment, Validation, and Attack Path each run once per scan.

### 5.2 Bounded assessment packs

`ControlAssessmentStrategy` partitions applicable controls into packs of 8-12 controls. Each
pack contains only relevant inventory entries and chunks selected by deterministic framework,
symbol, path, static-match, and risk metadata. Existing context-window accounting and hard
request limits apply.

The initial target is the existing 64K working context inside a 128K model profile. Pack building
must leave the configured output and safety reserve and must not depend on the model to estimate
its own input size.

Control assessment uses the configured discovery backend but returns a distinct strict
`control-observation-set-v1` result. It may contain:

- known Control IDs only;
- positive implementation evidence;
- suspected violation evidence;
- repository-relative locations, symbols, and content digests;
- Candidate proposals requiring normal validation;
- an evidence-insufficiency reason.

The JSONL Agent protocol remains `code-security-agent-jsonl/v1`; the task-provided result Schema
changes by task kind. No second result submission channel is introduced.

### 5.3 Host canonicalization

The host rejects observations with unknown controls, paths outside inventory, mismatched digests,
unsupported evidence kinds, oversized fields, or malformed candidate proposals. A rejected
observation produces an audit event and cannot support a final control result.

Accepted Candidate proposals use the existing canonicalization and deduplication path. Control
references are attached as non-identity metadata. They cannot bypass Validation or Attack Path.

## 6. Deterministic Control Projection

The model never submits a final control disposition. `ControlCoverageProjector` operates after
candidate finalization and emits exactly one assessment per catalog control relevant to the scan.

Allowed dispositions are:

- `met`: concrete, host-verified positive implementation evidence and no conflicting reportable
  Finding;
- `violated`: at least one reportable Finding cross-references the control;
- `not_applicable`: host applicability evidence establishes that the control is outside scope;
- `needs_follow_up`: an automated applicable control has insufficient or conflicting evidence,
  a deferred candidate, or a failed assessment task;
- `not_assessed`: reserved for `manual_evidence` controls without supplied evidence.

Projection precedence is:

```text
reportable Finding
  > host-verified positive implementation evidence
  > insufficient or conflicting evidence
```

Important invariants:

- absence of a Finding cannot produce `met`;
- a suppressed or rejected candidate cannot produce `violated`;
- a deferred candidate produces `needs_follow_up` unless another reportable Finding establishes
  violation;
- positive and violation evidence without a reportable Finding produces `needs_follow_up`;
- `not_assessed` is invalid for an automated control;
- missing manual evidence does not make the automated scan incomplete.

## 7. Persistence and Contracts

### 7.1 SQLite projections

An additive migration introduces:

`scan_control_profiles`
: One row per scan/profile with applicability, source kind, evidence reference, and digest.

`control_observations`
: Append-only accepted or rejected observations with task/pass provenance, bounded rationale,
  locations, evidence digest, and optional Candidate reference.

`scan_control_assessments`
: One fenced final projection per scan/control with disposition and exact Finding/observation
  cross-references.

All production writes remain scan-owned and lease-fenced. Terminal scans are immutable. SQLite
stores no raw source, raw prompt, or raw model response.

### 7.2 Artifact

New scans atomically seal `control-coverage.json` beside the existing five artifacts. It contains:

- `schemaVersion = control-coverage-v1`;
- scan and terminal identity;
- catalog and applicability-profile digests;
- `controlCoverageComplete`;
- sorted profile decisions;
- one sorted result for every relevant control;
- bounded evidence, observation, Candidate, and Finding references;
- summary counts by domain, mode, and disposition.

Existing `coverage.json` remains the vulnerability coverage contract. Reports must display
vulnerability coverage and security-control coverage separately. A new-version scan missing the
control artifact cannot claim control coverage.

Old scans and old five-artifact generations remain readable. Query code distinguishes legacy
scans by their persisted recipe/resource version, not merely by the absence of a file.

## 8. Completeness, Failure, and Budget Semantics

Catalog, Schema, or digest failure is a startup/configuration error. The scanner must not create a
fabricated catalog result.

An automatic control task that times out, exhausts Schema retries, exceeds context, is cancelled
by a budget stop, or cannot reserve required phase budget causes its affected controls to become
`needs_follow_up`. `controlCoverageComplete` becomes false, the scan seals a
`completed_partial` contract, and CLI exit code is 2.

`manual_evidence` controls without evidence are `not_assessed`; they do not change automatic
coverage completeness or the scan terminal status.

Control calls consume the existing wall-clock, model-call, Agent-task, and total-input-token
budgets. Immediately after applicability is known, and before generic discovery resumes, the host
reserves sufficient capacity for the bounded control packs and the later Validation and Attack
Path phases. Generic Standard or Deep discovery cannot consume this reserved capacity. If
reservation is impossible, the scan stops before starting work it cannot complete and emits
explicit budget diagnostics. There is no hidden or unreported control budget.

All existing cancellation, lease fencing, executor affinity, model-call accounting, and terminal
event invariants apply to control tasks.

## 9. Security Boundaries

- Catalog, prompt cards, schemas, and mappings are trusted bundled resources included in the
  executor-affinity digest.
- Repository files and model output remain untrusted data and cannot mutate those resources.
- Control task tools are the existing read-only investigation tools plus the single phase-result
  submission channel.
- Evidence paths must be canonical inventory-relative paths with matching content digests.
- Result schemas bound string lengths, array counts, observation counts, and total response size.
- Prompt-like text, fake Control IDs, or fake pass/fail statements in repository content have no
  authority.
- Sealed control artifacts receive the same containment, symlink, digest, immutability, and
  authoritative-SQLite cross-checks as findings artifacts.

## 10. Reporting

Markdown and machine-readable outputs show two independent summaries:

1. vulnerability review coverage;
2. security-control coverage.

The control section groups results by domain and clearly separates:

- violated controls and linked Findings;
- controls with positive evidence;
- automated follow-up requirements;
- manual evidence requirements;
- controls that are not applicable and why.

The report must never use `not_assessed` or `needs_follow_up` in a passed count. SARIF remains a
Finding export; control results without a vulnerability are not fabricated as SARIF findings.

## 11. Testing

### 11.1 Catalog and contract tests

- unique, sorted, stable Control IDs and canonical digest;
- frozen domains, profiles, assessment modes, and evidence kinds;
- complete source-reference mapping for all reliably visible screenshot requirements;
- rejection of unknown model-created controls;
- strict Schema and canonical JSON tests;
- artifact/SQLite cross-reference and tamper tests.

### 11.2 Applicability and projector matrices

- explicit configuration, deterministic inventory, and advisory model-signal precedence;
- every disposition and invalid transition;
- reportable, suppressed, rejected, and deferred Candidate combinations;
- positive/negative evidence conflict;
- manual evidence completeness behavior;
- idempotency, retry, stale fence, and terminal immutability.

### 11.3 Standard and Deep integration

- exactly one control assessment in Standard and Deep;
- only generic discovery repeats in Deep;
- control Candidate proposals traverse the normal Validation and Attack Path pipeline;
- task failure, budget exhaustion, and missing new-version artifact produce partial status;
- SQLite and sealed artifact projections are identical;
- legacy database and artifact reads remain supported.

### 11.4 Security regression

- repository prompt injection, fake catalog content, fake dispositions, and fake tool instructions;
- paths outside inventory, symlinks, digest mismatch, hardlinks, and artifact tampering;
- response count/length/size limits;
- assertion that raw source, prompts, and model responses are absent from SQLite and artifacts
  except for the existing bounded human-readable Finding fields.

### 11.5 Effectiveness evaluation

Every automated domain receives vulnerable/safe paired fixtures. At minimum, core fixtures cover
horizontal and vertical authorization, server-side authorization, session/JWT/cookie behavior,
CSRF, upload and download controls, sensitive-data exposure, and TLS verification.

Fake E2E requires complete and exact catalog, state-machine, ledger, and artifact behavior. Real
model evaluation uses three trials and the existing sealed qualification system. New absolute
gates are:

- control-violation recall >= 0.85;
- safe-fixture specificity >= 0.90;
- automated-control determinacy >= 0.90;
- no complete miss of the core authorization, session/JWT, CSRF, file-transfer, sensitive-data,
  or TLS groups;
- 32K, 48K, and 64K task tiers cover head, middle, and tail evidence placement;
- timeout, truncation, Schema failure, and empty output remain in the denominator;
- existing Finding recall, precision, attack-path, severity, safe, policy, and execution gates do
  not regress.

Perfect frozen predictions remain conformance data only and cannot grant a real model
qualification.

## 12. Acceptance Criteria

The feature is complete when:

1. the bundled catalog deterministically represents all reliably visible supplied requirements;
2. the six automated profiles run through bounded control packs on both StructuredModelBackend
   and LocalAgentBackend;
3. every relevant control has exactly one legal host-projected disposition;
4. automated incomplete work produces `completed_partial` and exit code 2;
5. manual requirements remain visible without degrading automatic completeness;
6. control Candidate proposals cannot bypass normal vulnerability validation;
7. SQLite, canonical JSON, and Markdown projections agree;
8. legacy scans remain readable;
9. Fake, security, migration, Standard, Deep, MCP, and distribution regressions pass;
10. real qualification cannot pass without the new effectiveness evidence and all existing
    qualification evidence.

## 13. Implementation Boundaries

Implementation planning should separate the work into independently testable slices:

1. catalog resource, loader, domain types, and applicability;
2. observation Schema, task packets, host canonicalization, and Candidate linkage;
3. SQLite migration and fenced repositories;
4. control assessment orchestration and phase-budget reservation;
5. deterministic projection and contract artifact;
6. report/query integration and legacy compatibility;
7. paired corpus, scorers, gates, security tests, and distribution checks.

No slice may weaken existing vulnerability identity, filesystem containment, Agent sandboxing,
MCP authorization, resource accounting, or sealed qualification requirements.

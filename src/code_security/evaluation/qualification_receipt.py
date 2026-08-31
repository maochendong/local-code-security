from __future__ import annotations

import hashlib
import hmac
import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from statistics import fmean, median
from typing import Any, Final, cast

from code_security.contracts.canonical import CanonicalizationError, canonical_bytes

from .bundle_attestation import BundleAttestationError, verify_execution_attestation
from .bundles import EvalBundleStore, VerifiedEvalBundle, verify_bundle
from .control_evidence import ControlEvidenceError, ControlEvidenceSet
from .control_scorer import (
    CONTROL_REQUIRED_GROUPS,
    ControlAggregateScore,
)
from .control_suite import load_bundled_control_qualification_suite
from .execution_attestation import TrustedExecutionAuthority
from .execution_evidence import (
    DiagnosticExecutionEvidenceError,
    verify_diagnostic_execution_evidence,
)
from .protocol import (
    EvalProfile,
    EvalProtocolError,
    PowerAnalysis,
    QualificationStatus,
    TrialBundle,
)
from .qualification import BaselineState, QualificationAssessment, qualify_profile

QUALIFICATION_RECEIPT_SCHEMA_VERSION: Final = "diagnostic-capability-receipt-v1"
_LEGACY_QUALIFICATION_RECEIPT_SCHEMA_VERSION: Final = "qualification-receipt-v1"
AGGREGATE_QUALIFICATION_RECEIPT_SCHEMA_VERSION: Final = "diagnostic-evaluation-receipt-v1"
_LEGACY_AGGREGATE_RECEIPT_SCHEMA_VERSION: Final = "aggregate-qualification-receipt-v2"
AGGREGATE_QUALIFICATION_TRUST_BOUNDARY: Final = "local-content-addressed-bundle-store-v1"
_DIAGNOSTIC_ISSUER_DIGEST: Final = hashlib.sha256(
    b"qualification-issuer-unavailable-v0.1"
).hexdigest()
_CAPABILITY_PHASES: Final = (
    "discovery",
    "control_assessment",
    "validation",
    "attack_path",
)
_CAPABILITY_TIERS: Final = (32_768, 49_152, 65_536)
_CAPABILITY_IDENTITIES: Final = (
    ("model-capability-core", "core", "structured-model"),
    ("model-capability-agentic", "agentic", "local-agent-jsonl"),
)
_REQUIRED_TRACK_NAMES: Final = (
    "scanner-e2e",
    "model-capability-core",
    "model-capability-agentic",
)
_DIAGNOSTIC_PROVENANCES: Final = (
    "local_diagnostic",
    "external_diagnostic",
    "conformance",
    "fake",
)


class QualificationReceiptError(ValueError):
    """A sealed bundle cannot prove a model's benchmark qualification."""


@dataclass(frozen=True, slots=True)
class VerifiedQualificationReceipt:
    bundle_id: str
    path: Path
    status: QualificationStatus
    provisional_outcome: str
    candidate_bundle_id: str
    baseline_bundle_id: str
    benchmark_protocol_id: str
    candidate_model_profile_digest: str
    evaluated_at: datetime
    assessment: Mapping[str, Any]

    @property
    def scope(self) -> str:
        return "capability_cell"

    @property
    def authorizes_model_profile(self) -> bool:
        return False

    @property
    def grants_benchmark_qualification(self) -> bool:
        # A single phase/tier comparison is useful diagnostic evidence, but it
        # cannot prove the Scanner E2E + complete Core/Agentic qualification
        # matrix required to authorize a ModelProfile.
        return False

    def matches_model_profile(self, identity: Mapping[str, object] | str) -> bool:
        if isinstance(identity, str):
            digest = _digest(identity, "model profile identity")
        elif isinstance(identity, Mapping):
            digest = hashlib.sha256(_canonical(identity, "model profile identity")).hexdigest()
        else:
            raise QualificationReceiptError(
                "model profile identity must be a mapping or sha256 digest"
            )
        return hmac.compare_digest(self.candidate_model_profile_digest, digest)

    def grants_benchmark_for(self, identity: Mapping[str, object] | str) -> bool:
        return self.grants_benchmark_qualification and self.matches_model_profile(identity)


@dataclass(frozen=True, slots=True)
class AggregateQualificationEvidence:
    scanner_candidate: VerifiedEvalBundle
    capability_pairs: tuple[tuple[VerifiedEvalBundle, VerifiedEvalBundle], ...]


@dataclass(frozen=True, slots=True)
class AggregateCapabilityCell:
    track: str
    mode: str
    phase: str
    backend: str
    budget_tier: int
    candidate_bundle_id: str
    candidate_path: Path
    reference_bundle_id: str
    reference_path: Path
    candidate_protocol_id: str
    reference_protocol_id: str
    candidate_provenance: str
    reference_provenance: str

    @property
    def key(self) -> tuple[str, str, int]:
        return (self.track, self.phase, self.budget_tier)

    def to_mapping(self) -> dict[str, object]:
        return {
            "track": self.track,
            "mode": self.mode,
            "phase": self.phase,
            "backend": self.backend,
            "budgetTier": self.budget_tier,
            "candidateBundleId": self.candidate_bundle_id,
            "candidatePath": str(self.candidate_path),
            "referenceBundleId": self.reference_bundle_id,
            "referencePath": str(self.reference_path),
            "candidateProtocolId": self.candidate_protocol_id,
            "referenceProtocolId": self.reference_protocol_id,
            "candidateProvenance": self.candidate_provenance,
            "referenceProvenance": self.reference_provenance,
        }


@dataclass(frozen=True, slots=True)
class VerifiedAggregateQualificationReceipt:
    bundle_id: str
    path: Path
    status: QualificationStatus
    provisional_outcome: str
    reasons: tuple[str, ...]
    assessment: Mapping[str, Any]
    candidate_model_profile_digest: str
    reference_model_profile_digest: str
    reference_suite_digest: str
    evaluated_at: datetime
    expires_at: datetime | None
    execution_profile: Mapping[str, Any]
    execution_profile_digest: str
    matrix_digest: str
    required_tracks: tuple[str, ...]
    provenance_summary: Mapping[str, Any]
    scanner_candidate_bundle_id: str
    capability_cells: tuple[AggregateCapabilityCell, ...]
    evidence_bundle_ids: tuple[str, ...]
    authority_digest: str
    authority_verified: bool
    runner_approvals: tuple[Mapping[str, str], ...]

    @property
    def grants_benchmark_qualification(self) -> bool:
        return False

    def matches_model_profile(self, identity: Mapping[str, object] | str) -> bool:
        if isinstance(identity, str):
            digest = _digest(identity, "model profile identity")
        elif isinstance(identity, Mapping):
            digest = hashlib.sha256(_canonical(identity, "model profile identity")).hexdigest()
        else:
            raise QualificationReceiptError(
                "model profile identity must be a mapping or sha256 digest"
            )
        return hmac.compare_digest(self.candidate_model_profile_digest, digest)

    def matches_execution_profile(self, execution_profile: Mapping[str, object]) -> bool:
        digest = hashlib.sha256(
            _canonical(execution_profile, "model execution profile")
        ).hexdigest()
        return hmac.compare_digest(self.execution_profile_digest, digest)

    def grants_benchmark_for(
        self,
        identity: Mapping[str, object] | str,
        execution_profile: Mapping[str, object],
    ) -> bool:
        return (
            self.grants_benchmark_qualification
            and self.matches_model_profile(identity)
            and self.matches_execution_profile(execution_profile)
        )


@dataclass(frozen=True, slots=True)
class _PreparedAggregateEvidence:
    status: QualificationStatus
    reasons: tuple[str, ...]
    assessment: Mapping[str, Any]
    model_profile_digest: str
    reference_model_profile_digest: str
    reference_suite_digest: str
    execution_profile: Mapping[str, Any]
    execution_profile_digest: str
    expires_at: datetime | None
    scanner_provenance: str
    scanner_bundle: VerifiedEvalBundle
    cells: tuple[AggregateCapabilityCell, ...]
    evidence_bundle_ids: tuple[str, ...]
    matrix_digest: str
    runner_approvals: tuple[Mapping[str, str], ...]


def seal_aggregate_qualification_receipt(
    store: EvalBundleStore,
    *,
    evidence: AggregateQualificationEvidence,
    evaluated_at: datetime,
    trusted_authority: TrustedExecutionAuthority | None = None,
    bootstrap_iterations: int = 10_000,
) -> VerifiedAggregateQualificationReceipt:
    """Seal the complete local qualification matrix.

    This is a local trust artifact, not a remotely signed attestation.  Its
    content address protects against unnoticed mutation and its verifier
    re-opens every referenced local bundle and approval document.
    """

    # Current receipts are diagnostic artifacts. A caller-supplied legacy
    # authority must not turn unsigned comparison evidence into an
    # authorization gate (or into something that looks authorizing).
    del trusted_authority
    prepared = _prepare_aggregate_evidence(
        evidence,
        evaluated_at=evaluated_at,
        bootstrap_iterations=bootstrap_iterations,
    )
    document = _aggregate_document(
        prepared,
        evaluated_at=evaluated_at,
        bootstrap_iterations=bootstrap_iterations,
        authority_digest=_DIAGNOSTIC_ISSUER_DIGEST,
    )
    scanner = prepared.scanner_bundle
    manifest = {
        key: value
        for key, value in scanner.manifest.items()
        if key not in {"bundleId", "artifacts"}
    }
    manifest["bundleKind"] = "qualification"
    manifest["referenceMetadata"] = None
    reference = store.seal(manifest, {"aggregate-qualification.json": document})
    return verify_aggregate_qualification_receipt(reference.path)


def verify_aggregate_qualification_receipt(
    path: Path,
    *,
    now: datetime | None = None,
    trusted_authority: TrustedExecutionAuthority | None = None,
) -> VerifiedAggregateQualificationReceipt:
    bundle = verify_bundle(path)
    if bundle.manifest.get("bundleKind") != "qualification":
        raise QualificationReceiptError(
            "aggregate qualification receipt bundleKind must be qualification"
        )
    if set(bundle.documents) != {"aggregate-qualification.json"}:
        raise QualificationReceiptError(
            "aggregate qualification bundle must contain exactly aggregate-qualification.json"
        )
    document = _mapping(
        bundle.documents["aggregate-qualification.json"],
        "aggregate qualification receipt",
    )
    schema_version = document.get("schemaVersion")
    document_keys = {
            "schemaVersion",
            "status",
            "assessment",
            "candidateModelProfileDigest",
            "referenceModelProfileDigest",
            "referenceSuiteDigest",
            "evaluatedAt",
            "expiresAt",
            "executionProfile",
            "executionProfileDigest",
            "bootstrapIterations",
            "trustBoundary",
            "requiredTracks",
            "scannerEvidence",
            "capabilityCells",
            "evidenceBundleIds",
            "matrixDigest",
            "authorityDigest",
            "runnerApprovals",
        }
    is_legacy = schema_version == _LEGACY_AGGREGATE_RECEIPT_SCHEMA_VERSION
    if schema_version == AGGREGATE_QUALIFICATION_RECEIPT_SCHEMA_VERSION:
        document_keys.update(
            {"provisionalOutcome", "authorizesModelProfile", "provenanceSummary"}
        )
    elif schema_version != _LEGACY_AGGREGATE_RECEIPT_SCHEMA_VERSION:
        raise QualificationReceiptError(
            "aggregate qualification receipt schemaVersion is unsupported"
        )
    _exact_keys(document, document_keys, "aggregate qualification receipt")
    reported_status = _status(document.get("status"), "aggregate qualification status")
    if schema_version == AGGREGATE_QUALIFICATION_RECEIPT_SCHEMA_VERSION:
        if reported_status is not QualificationStatus.NOT_EVALUABLE:
            raise QualificationReceiptError("diagnostic receipt status must be not_evaluable")
        if document.get("authorizesModelProfile") is not False:
            raise QualificationReceiptError(
                "diagnostic receipt authorizesModelProfile must be false"
            )
        provisional_outcome = _provisional_outcome_value(document.get("provisionalOutcome"))
    else:
        provisional_outcome = _provisional_outcome(reported_status)
    authority_digest = _digest(
        document.get("authorityDigest"), "aggregate qualification authority digest"
    )
    if is_legacy and trusted_authority is not None and not hmac.compare_digest(
        authority_digest, trusted_authority.public_key_digest
    ):
        raise QualificationReceiptError(
            "aggregate qualification authority does not match the installation trust anchor"
        )
    if not is_legacy and not hmac.compare_digest(
        authority_digest, _DIAGNOSTIC_ISSUER_DIGEST
    ):
        raise QualificationReceiptError(
            "diagnostic receipt authorityDigest must identify the unavailable issuer"
        )
    provenance_summary = (
        _validated_provenance_summary(document.get("provenanceSummary"))
        if not is_legacy
        else {}
    )
    assessment = _mapping(document.get("assessment"), "aggregate qualification assessment")
    if document.get("trustBoundary") != AGGREGATE_QUALIFICATION_TRUST_BOUNDARY:
        raise QualificationReceiptError(
            "aggregate qualification receipt trust boundary is unsupported"
        )
    evaluated_at = _datetime(document.get("evaluatedAt"), "aggregate qualification evaluatedAt")
    raw_expires_at = document.get("expiresAt")
    expires_at = (
        None
        if raw_expires_at is None
        else _datetime(raw_expires_at, "aggregate qualification expiresAt")
    )
    execution_profile = _execution_profile_document(
        document.get("executionProfile"), "aggregate execution profile"
    )
    execution_profile_digest = _digest(
        document.get("executionProfileDigest"),
        "aggregate execution profile digest",
    )
    bootstrap_iterations = _positive_integer(
        document.get("bootstrapIterations"), "aggregate bootstrapIterations"
    )
    model_digest = _digest(
        document.get("candidateModelProfileDigest"),
        "aggregate candidate model profile digest",
    )
    reference_model_digest = _digest(
        document.get("referenceModelProfileDigest"),
        "aggregate reference model profile digest",
    )
    reference_suite_digest = _digest(
        document.get("referenceSuiteDigest"), "aggregate reference suite digest"
    )
    matrix_digest = _digest(document.get("matrixDigest"), "aggregate matrix digest")
    required_tracks = _validate_required_tracks(document.get("requiredTracks"))

    scanner_evidence = _mapping(document.get("scannerEvidence"), "scanner evidence")
    _exact_keys(scanner_evidence, {"bundleId", "path"}, "scanner evidence")
    scanner = _load_evidence_bundle(scanner_evidence, "scanner evidence")
    raw_cells = _array(document.get("capabilityCells"), "aggregate capability cells")
    pairs: list[tuple[VerifiedEvalBundle, VerifiedEvalBundle]] = []
    parsed_cells: list[AggregateCapabilityCell] = []
    for index, raw_cell in enumerate(raw_cells):
        cell_mapping = _mapping(raw_cell, f"aggregate capability cell {index}")
        parsed_cell, candidate, reference = _load_capability_cell(
            cell_mapping, index, legacy=is_legacy
        )
        parsed_cells.append(parsed_cell)
        pairs.append((candidate, reference))

    prepared = _prepare_aggregate_evidence(
        AggregateQualificationEvidence(scanner, tuple(pairs)),
        evaluated_at=evaluated_at,
        bootstrap_iterations=bootstrap_iterations,
        trusted_authority=trusted_authority if is_legacy else None,
        include_unverified_approvals=is_legacy and bool(document.get("runnerApprovals")),
        legacy=is_legacy,
    )
    expected_document = _aggregate_document(
        prepared,
        evaluated_at=evaluated_at,
        bootstrap_iterations=bootstrap_iterations,
        authority_digest=authority_digest,
        legacy=is_legacy,
    )
    if _canonical(document, "aggregate qualification receipt") != _canonical(
        expected_document, "reconstructed aggregate qualification receipt"
    ):
        raise QualificationReceiptError(
            "aggregate qualification receipt does not match its reverified evidence"
        )
    if matrix_digest != prepared.matrix_digest:
        raise QualificationReceiptError("aggregate matrix digest does not match evidence")
    if model_digest != prepared.model_profile_digest:
        raise QualificationReceiptError(
            "aggregate candidate model profile digest does not match evidence"
        )
    if reference_model_digest != prepared.reference_model_profile_digest:
        raise QualificationReceiptError(
            "aggregate reference model profile digest does not match evidence"
        )
    if reference_suite_digest != prepared.reference_suite_digest:
        raise QualificationReceiptError("aggregate reference suite digest does not match evidence")
    if execution_profile_digest != prepared.execution_profile_digest:
        raise QualificationReceiptError(
            "aggregate execution profile digest does not match evidence"
        )
    if _canonical(execution_profile, "aggregate execution profile") != _canonical(
        prepared.execution_profile, "reconstructed aggregate execution profile"
    ):
        raise QualificationReceiptError("aggregate execution profile does not match evidence")
    if expires_at != prepared.expires_at:
        raise QualificationReceiptError("aggregate qualification expiry does not match evidence")
    if required_tracks != _REQUIRED_TRACK_NAMES:
        raise QualificationReceiptError("aggregate required track matrix is incomplete")
    manifest_model = bundle.manifest.get("modelProfile")
    if (
        not isinstance(manifest_model, Mapping)
        or hashlib.sha256(
            _canonical(manifest_model, "aggregate manifest model profile")
        ).hexdigest()
        != model_digest
    ):
        raise QualificationReceiptError(
            "aggregate receipt model profile does not match its manifest"
        )
    for field in (
        "track",
        "mode",
        "phase",
        "backend",
        "budgetTier",
        "benchmarkProtocolId",
    ):
        if bundle.manifest.get(field) != scanner.manifest.get(field):
            raise QualificationReceiptError(
                f"aggregate receipt manifest does not match Scanner E2E field {field}"
            )
    checked_at = datetime.now(UTC) if now is None else now
    if checked_at.tzinfo is None:
        raise QualificationReceiptError(
            "aggregate qualification verification time must be timezone-aware"
        )
    del checked_at
    return VerifiedAggregateQualificationReceipt(
        bundle.bundle_id,
        bundle.path,
        QualificationStatus.NOT_EVALUABLE,
        provisional_outcome,
        prepared.reasons,
        assessment,
        model_digest,
        reference_model_digest,
        reference_suite_digest,
        evaluated_at,
        expires_at,
        execution_profile,
        execution_profile_digest,
        matrix_digest,
        required_tracks,
        provenance_summary,
        scanner.bundle_id,
        tuple(parsed_cells),
        prepared.evidence_bundle_ids,
        authority_digest,
        is_legacy and trusted_authority is not None,
        prepared.runner_approvals,
    )


def _prepare_aggregate_evidence(
    evidence: AggregateQualificationEvidence,
    *,
    evaluated_at: datetime,
    bootstrap_iterations: int,
    trusted_authority: TrustedExecutionAuthority | None = None,
    include_unverified_approvals: bool = False,
    legacy: bool = False,
) -> _PreparedAggregateEvidence:
    if evaluated_at.tzinfo is None:
        raise QualificationReceiptError(
            "aggregate qualification evaluatedAt must be timezone-aware"
        )
    _positive_integer(bootstrap_iterations, "aggregate bootstrapIterations")
    scanner = evidence.scanner_candidate
    runner_approvals = _aggregate_execution_approvals(
        evidence,
        trusted_authority,
        include_unverified=include_unverified_approvals,
    )
    scanner_profile = _verified_profile(scanner, expected_kind="candidate")
    _require_control_protocol_bindings(scanner_profile, context="Scanner E2E")
    if (
        scanner_profile.track,
        scanner_profile.mode,
        scanner_profile.phase,
        scanner_profile.backend,
        scanner.manifest.get("budgetTier"),
    ) != ("scanner-e2e", "scanner", "full", "scan-engine", None):
        raise QualificationReceiptError(
            "aggregate qualification requires one Scanner E2E candidate"
        )
    scanner_provenance = _require_diagnostic_execution_evidence(
        scanner, context="Scanner E2E provenance"
    )
    scanner_assessment = _scanner_assessment(scanner)
    model_digest = scanner_profile.model_profile_digest
    execution_profile = _execution_profile_from_manifest(scanner.manifest, "Scanner E2E candidate")
    execution_profile_digest = hashlib.sha256(
        _canonical(execution_profile, "Scanner E2E execution profile")
    ).hexdigest()

    expected_keys = {
        (track, phase, tier)
        for track, _mode, _backend in _CAPABILITY_IDENTITIES
        for phase in _CAPABILITY_PHASES
        for tier in _CAPABILITY_TIERS
    }
    cells: list[AggregateCapabilityCell] = []
    seen: set[tuple[str, str, int]] = set()
    reference_model_digests: set[str] = set()
    reference_suite_digests: set[str] = set()
    reference_expiries: list[datetime] = []
    capability_assessments: dict[tuple[str, str, int], QualificationAssessment] = {}
    for candidate, reference in evidence.capability_pairs:
        (
            cell,
            candidate_model_digest,
            reference_model_digest,
            reference_suite_digest,
            candidate_execution_profile,
            reference_expiry,
            assessment,
        ) = _qualify_capability_pair(
            candidate,
            reference,
            evaluated_at=evaluated_at,
            bootstrap_iterations=bootstrap_iterations,
        )
        if cell.key in seen:
            raise QualificationReceiptError(f"duplicate aggregate capability cell {cell.key}")
        seen.add(cell.key)
        if candidate_model_digest != model_digest:
            raise QualificationReceiptError(
                f"candidate model identity differs in aggregate cell {cell.key}"
            )
        reference_model_digests.add(reference_model_digest)
        reference_suite_digests.add(reference_suite_digest)
        _require_capability_execution_profile(
            execution_profile,
            candidate_execution_profile,
            tier=cell.budget_tier,
            cell=cell.key,
        )
        if reference_expiry is not None:
            reference_expiries.append(reference_expiry)
        cells.append(cell)
        capability_assessments[cell.key] = assessment
    missing = sorted(expected_keys - seen)
    unexpected = sorted(seen - expected_keys)
    if missing or unexpected:
        raise QualificationReceiptError(
            "aggregate qualification capability matrix has missing or unexpected "
            f"cells: missing={missing}, unexpected={unexpected}"
        )
    if len(reference_model_digests) != 1:
        raise QualificationReceiptError(
            "all aggregate cells must use the same reference model identity"
        )
    if len(reference_suite_digests) != 1:
        raise QualificationReceiptError(
            "all aggregate cells must use the same reference provider, endpoint, "
            "server fingerprint, and canary suite"
        )
    ordered_cells = tuple(sorted(cells, key=lambda cell: cell.key))
    evidence_ids = tuple(
        sorted(
            {
                scanner.bundle_id,
                *(
                    bundle_id
                    for cell in ordered_cells
                    for bundle_id in (
                        cell.candidate_bundle_id,
                        cell.reference_bundle_id,
                    )
                ),
            }
        )
    )
    if len(evidence_ids) != 1 + len(ordered_cells) * 2:
        raise QualificationReceiptError("aggregate qualification evidence bundles must be distinct")
    matrix_material = {
        "requiredTracks": _required_tracks_document(),
        "scannerEvidence": {
            "bundleId": scanner.bundle_id,
            "path": str(scanner.path),
        },
        "capabilityCells": [
            _capability_cell_document(cell, legacy=legacy) for cell in ordered_cells
        ],
        "evidenceBundleIds": list(evidence_ids),
        "runnerApprovals": [dict(row) for row in runner_approvals],
    }
    matrix_digest = hashlib.sha256(
        _canonical(matrix_material, "aggregate qualification matrix")
    ).hexdigest()
    ordered_assessments = tuple((cell, capability_assessments[cell.key]) for cell in ordered_cells)
    statuses = (
        _status(scanner_assessment["status"], "Scanner E2E assessment status"),
        *(assessment.status for _cell, assessment in ordered_assessments),
    )
    if QualificationStatus.NOT_EVALUABLE in statuses:
        aggregate_status = QualificationStatus.NOT_EVALUABLE
    elif QualificationStatus.NOT_QUALIFIED in statuses:
        aggregate_status = QualificationStatus.NOT_QUALIFIED
    elif QualificationStatus.PROVISIONAL in statuses:
        aggregate_status = QualificationStatus.PROVISIONAL
    else:
        aggregate_status = QualificationStatus.BENCHMARK_QUALIFIED
    cleanup_uncertain = any(
        _bundle_cleanup_uncertain(bundle)
        for bundle in (
            scanner,
            *(
                bundle
                for candidate, reference in evidence.capability_pairs
                for bundle in (candidate, reference)
            ),
        )
    )
    if cleanup_uncertain:
        aggregate_status = QualificationStatus.PROVISIONAL
    reasons = tuple(
        [
            _text(reason, "Scanner E2E assessment reason")
            for reason in _array(scanner_assessment["reasons"], "Scanner E2E assessment reasons")
        ]
        + [
            f"capability cell {cell.key}: {reason}"
            for cell, assessment in ordered_assessments
            for reason in assessment.reasons
        ]
        + (["diagnostic process cleanup was uncertain"] if cleanup_uncertain else [])
    )
    assessment_document: Mapping[str, Any] = {
        "status": aggregate_status.value,
        "reasons": list(reasons),
        "scanner": scanner_assessment,
        "capabilityCells": [
            {
                "track": cell.track,
                "phase": cell.phase,
                "budgetTier": cell.budget_tier,
                "assessment": assessment.to_mapping(),
            }
            for cell, assessment in ordered_assessments
        ],
    }
    return _PreparedAggregateEvidence(
        aggregate_status,
        reasons,
        assessment_document,
        model_digest,
        next(iter(reference_model_digests)),
        next(iter(reference_suite_digests)),
        execution_profile,
        execution_profile_digest,
        min(reference_expiries) if reference_expiries else None,
        scanner_provenance,
        scanner,
        ordered_cells,
        evidence_ids,
        matrix_digest,
        runner_approvals,
    )


def _aggregate_document(
    prepared: _PreparedAggregateEvidence,
    *,
    evaluated_at: datetime,
    bootstrap_iterations: int,
    authority_digest: str,
    legacy: bool = False,
) -> dict[str, object]:
    document: dict[str, object] = {
        "schemaVersion": (
            _LEGACY_AGGREGATE_RECEIPT_SCHEMA_VERSION
            if legacy
            else AGGREGATE_QUALIFICATION_RECEIPT_SCHEMA_VERSION
        ),
        "status": (
            prepared.status.value if legacy else QualificationStatus.NOT_EVALUABLE.value
        ),
        "assessment": prepared.assessment,
        "candidateModelProfileDigest": prepared.model_profile_digest,
        "referenceModelProfileDigest": prepared.reference_model_profile_digest,
        "referenceSuiteDigest": prepared.reference_suite_digest,
        "evaluatedAt": evaluated_at.isoformat(),
        "expiresAt": (prepared.expires_at.isoformat() if prepared.expires_at is not None else None),
        "executionProfile": prepared.execution_profile,
        "executionProfileDigest": prepared.execution_profile_digest,
        "bootstrapIterations": bootstrap_iterations,
        "trustBoundary": AGGREGATE_QUALIFICATION_TRUST_BOUNDARY,
        "requiredTracks": _required_tracks_document(),
        "scannerEvidence": {
            "bundleId": prepared.scanner_bundle.bundle_id,
            "path": str(prepared.scanner_bundle.path),
        },
        "capabilityCells": [
            _capability_cell_document(cell, legacy=legacy) for cell in prepared.cells
        ],
        "evidenceBundleIds": list(prepared.evidence_bundle_ids),
        "matrixDigest": prepared.matrix_digest,
        "authorityDigest": _digest(authority_digest, "aggregate qualification authority digest"),
        "runnerApprovals": [dict(row) for row in prepared.runner_approvals],
    }
    if not legacy:
        document["provisionalOutcome"] = _provisional_outcome(prepared.status)
        document["authorizesModelProfile"] = False
        document["provenanceSummary"] = _provenance_summary(
            prepared.scanner_provenance, prepared.cells
        )
    return document


def _provenance_summary(
    scanner: str,
    cells: Sequence[AggregateCapabilityCell],
) -> dict[str, object]:
    counts = {provenance: 0 for provenance in _DIAGNOSTIC_PROVENANCES}
    counts[scanner] += 1
    for cell in cells:
        counts[cell.candidate_provenance] += 1
        counts[cell.reference_provenance] += 1
    return {"scanner": scanner, "bundleCounts": counts}


def _validated_provenance_summary(value: object) -> Mapping[str, Any]:
    summary = _mapping(value, "diagnostic provenance summary")
    _exact_keys(summary, {"scanner", "bundleCounts"}, "diagnostic provenance summary")
    scanner = _diagnostic_provenance(summary.get("scanner"), "scanner provenance")
    raw_counts = _mapping(
        summary.get("bundleCounts"), "diagnostic provenance bundle counts"
    )
    _exact_keys(
        raw_counts,
        set(_DIAGNOSTIC_PROVENANCES),
        "diagnostic provenance bundle counts",
    )
    counts: dict[str, int] = {}
    for provenance in _DIAGNOSTIC_PROVENANCES:
        count = raw_counts.get(provenance)
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            raise QualificationReceiptError(
                f"diagnostic provenance count {provenance} must be a non-negative integer"
            )
        counts[provenance] = count
    if sum(counts.values()) != 49:
        raise QualificationReceiptError(
            "diagnostic provenance summary must account for all 49 evidence bundles"
        )
    return {"scanner": scanner, "bundleCounts": counts}


def _diagnostic_provenance(value: object, context: str) -> str:
    if not isinstance(value, str) or value not in _DIAGNOSTIC_PROVENANCES:
        raise QualificationReceiptError(
            f"{context} must be one of {list(_DIAGNOSTIC_PROVENANCES)}"
        )
    return value


def _capability_cell_document(
    cell: AggregateCapabilityCell, *, legacy: bool
) -> dict[str, object]:
    document = cell.to_mapping()
    if legacy:
        document.pop("candidateProvenance")
        document.pop("referenceProvenance")
    return document


def _provisional_outcome(status: QualificationStatus) -> str:
    if status is QualificationStatus.BENCHMARK_QUALIFIED:
        return "pass"
    if status is QualificationStatus.NOT_QUALIFIED:
        return "fail"
    return "incomplete"


def _provisional_outcome_value(value: object) -> str:
    if not isinstance(value, str) or value not in {"pass", "fail", "incomplete"}:
        raise QualificationReceiptError("diagnostic provisionalOutcome is invalid")
    return value


def _bundle_cleanup_uncertain(bundle: VerifiedEvalBundle) -> bool:
    run_results = bundle.documents.get("run-results.json")
    return isinstance(run_results, Mapping) and run_results.get("cleanupStatus") == "uncertain"


def _aggregate_execution_approvals(
    evidence: AggregateQualificationEvidence,
    authority: TrustedExecutionAuthority | None,
    *,
    include_unverified: bool = False,
) -> tuple[Mapping[str, str], ...]:
    if authority is None and not include_unverified:
        return ()
    requested: list[tuple[VerifiedEvalBundle, str]] = [
        (evidence.scanner_candidate, "candidate_execution")
    ]
    requested.extend(
        item
        for candidate, reference in evidence.capability_pairs
        for item in (
            (candidate, "candidate_execution"),
            (reference, "reference_approval"),
        )
    )
    rows: list[Mapping[str, str]] = []
    try:
        for bundle, purpose in requested:
            if authority is None:
                boundary = _mapping(
                    bundle.documents.get("execution-boundary.json"),
                    "aggregate execution boundary",
                )
                lifecycle = _mapping(
                    bundle.documents.get("execution-lifecycle.json"),
                    "aggregate execution lifecycle",
                )
                permit = _mapping(
                    lifecycle.get("permit"),
                    "aggregate execution permit",
                )
                attestation_name = (
                    "approval-attestation.json"
                    if purpose == "reference_approval"
                    else "execution-attestation.json"
                )
                attestation = _mapping(
                    bundle.documents.get(attestation_name),
                    "aggregate execution attestation",
                )
                row = {
                    "bundleId": bundle.bundle_id,
                    "purpose": purpose,
                    "runnerApprovalId": _digest(
                        boundary.get("runnerApprovalId"), "runner approval ID"
                    ),
                    "runnerApprovalDigest": _digest(
                        boundary.get("runnerApprovalDigest"), "runner approval digest"
                    ),
                    "runnerIdentityDigest": _digest(
                        boundary.get("runnerIdentityDigest"), "runner identity digest"
                    ),
                    "authorityDigest": _digest(
                        boundary.get("authorityDigest"), "runner authority digest"
                    ),
                    "permitId": _digest(permit.get("permitId"), "execution permit ID"),
                    "lifecycleDigest": hashlib.sha256(
                        _canonical(lifecycle, "aggregate execution lifecycle")
                    ).hexdigest(),
                    "attestationDigest": hashlib.sha256(
                        _canonical(attestation, "aggregate execution attestation")
                    ).hexdigest(),
                }
            else:
                verified = verify_execution_attestation(
                    bundle,
                    authority,
                    expected_purpose=cast(Any, purpose),
                )
                row = {
                    "bundleId": bundle.bundle_id,
                    "purpose": purpose,
                    "runnerApprovalId": verified.runner_approval_id,
                    "runnerApprovalDigest": verified.runner_approval_digest,
                    "runnerIdentityDigest": verified.runner_identity_digest,
                    "authorityDigest": verified.authority_digest,
                    "permitId": verified.permit_id,
                    "lifecycleDigest": verified.lifecycle_digest,
                    "attestationDigest": verified.attestation_digest,
                }
            rows.append(row)
    except BundleAttestationError as exc:
        raise QualificationReceiptError(
            f"aggregate execution evidence is not trusted: {exc}"
        ) from exc
    ordered = tuple(sorted(rows, key=lambda row: row["bundleId"]))
    if len(ordered) != 49 or len({row["bundleId"] for row in ordered}) != 49:
        raise QualificationReceiptError(
            "aggregate runner approvals have missing or duplicate evidence; "
            "all 49 distinct bundles are required"
        )
    authority_digests = {row["authorityDigest"] for row in ordered}
    if len(authority_digests) != 1:
        raise QualificationReceiptError(
            "aggregate runner approvals must use one installation authority"
        )
    if len({row["permitId"] for row in ordered}) != 49:
        raise QualificationReceiptError(
            "aggregate execution evidence must use 49 distinct one-shot permits"
        )
    return ordered


def _required_tracks_document() -> list[dict[str, object]]:
    return [
        {
            "track": "scanner-e2e",
            "mode": "scanner",
            "backend": "scan-engine",
            "phases": ["full"],
            "budgetTiers": [None],
        },
        {
            "track": "model-capability-core",
            "mode": "core",
            "backend": "structured-model",
            "phases": list(_CAPABILITY_PHASES),
            "budgetTiers": list(_CAPABILITY_TIERS),
        },
        {
            "track": "model-capability-agentic",
            "mode": "agentic",
            "backend": "local-agent-jsonl",
            "phases": list(_CAPABILITY_PHASES),
            "budgetTiers": list(_CAPABILITY_TIERS),
        },
    ]


def _validate_required_tracks(value: object) -> tuple[str, ...]:
    if _canonical(value, "aggregate required tracks") != _canonical(
        _required_tracks_document(), "required qualification tracks"
    ):
        raise QualificationReceiptError("aggregate required track matrix is incomplete")
    return _REQUIRED_TRACK_NAMES


def _require_diagnostic_execution_evidence(
    bundle: VerifiedEvalBundle,
    *,
    context: str,
) -> str:
    try:
        return verify_diagnostic_execution_evidence(bundle)
    except DiagnosticExecutionEvidenceError as exc:
        raise QualificationReceiptError(
            f"{context} diagnostic execution evidence is invalid: {exc}"
        ) from exc


def _scanner_assessment(bundle: VerifiedEvalBundle) -> Mapping[str, Any]:
    results = _bundle_document(bundle, "run-results.json")
    _require_diagnostic_execution_evidence(bundle, context="Scanner E2E")
    declared_score, declared_trial_scores = _control_metrics_evidence(
        results,
        context="Scanner E2E",
    )
    evidence = _trusted_control_evidence(
        bundle,
        target="scanner",
        context="Scanner E2E",
    )
    _require_control_score_parity(
        declared_score,
        declared_trial_scores,
        evidence,
        context="Scanner E2E",
    )
    control_score = evidence.score
    aggregate_passed = results.get("absoluteGatesPassed")
    if not isinstance(aggregate_passed, bool):
        raise QualificationReceiptError(
            "Scanner E2E aggregate absolute gate result must be boolean"
        )
    raw_trials = results.get("trials")
    if not isinstance(raw_trials, list) or len(raw_trials) != 3:
        raise QualificationReceiptError(
            "Scanner E2E aggregate evidence requires exactly three trials"
        )
    manifest_trials = bundle.manifest.get("trials")
    if not isinstance(manifest_trials, list) or len(manifest_trials) != 3:
        raise QualificationReceiptError(
            "Scanner E2E aggregate manifest requires exactly three trials"
        )
    expected = {
        (trial.get("trialId"), trial.get("seed"))
        for trial in manifest_trials
        if isinstance(trial, Mapping)
    }
    actual: set[tuple[object, object]] = set()
    trial_candidate_recall: list[dict[str, tuple[int, int, float | None]]] = []
    failed_trial_ids: list[str] = []
    for trial in raw_trials:
        trial_mapping = _mapping(trial, "Scanner E2E trial")
        fixture_rows = _array(trial_mapping.get("fixtures"), "Scanner E2E trial fixture evidence")
        if not fixture_rows:
            raise QualificationReceiptError("Scanner E2E trial fixture evidence must not be empty")
        fixture_ids = tuple(
            _text(
                _mapping(row, "Scanner E2E fixture row").get("fixtureId"),
                "Scanner E2E fixture ID",
            )
            for row in fixture_rows
        )
        if len(set(fixture_ids)) != len(fixture_ids):
            raise QualificationReceiptError(
                "Scanner E2E trial fixture evidence contains duplicates"
            )
        trial_passed = trial_mapping.get("absolutePassed")
        if not isinstance(trial_passed, bool):
            raise QualificationReceiptError(
                "Scanner E2E trial absolute gate result must be boolean"
            )
        trial_id = _text(trial_mapping.get("trialId"), "Scanner E2E trial ID")
        if not trial_passed:
            failed_trial_ids.append(trial_id)
        if trial_mapping.get("candidateEvidenceComplete") is not True:
            raise QualificationReceiptError(
                "Scanner E2E candidate evidence must be complete in every trial"
            )
        trial_candidate_recall.append(
            _candidate_recall_document(
                trial_mapping.get("candidateRecall"),
                "Scanner E2E trial candidate recall",
            )
        )
        actual.add((trial_mapping.get("trialId"), trial_mapping.get("seed")))
    if actual != expected or len(actual) != 3:
        raise QualificationReceiptError("Scanner E2E trial IDs or seeds do not match its manifest")
    if results.get("candidateEvidenceComplete") is not True:
        raise QualificationReceiptError("Scanner E2E candidate evidence is incomplete")
    aggregate = _candidate_recall_document(
        results.get("candidateRecall"), "Scanner E2E aggregate candidate recall"
    )
    for origin in ("staticOnly", "modelOnly", "combined"):
        trial_tp = sum(value[origin][0] for value in trial_candidate_recall)
        trial_fn = sum(value[origin][1] for value in trial_candidate_recall)
        aggregate_tp, aggregate_fn, _recall = aggregate[origin]
        if (aggregate_tp, aggregate_fn) != (trial_tp, trial_fn):
            raise QualificationReceiptError(
                "Scanner E2E aggregate candidate recall does not match its trials"
            )
    declared_trials_passed = not failed_trial_ids
    if aggregate_passed is not declared_trials_passed:
        raise QualificationReceiptError(
            "Scanner E2E aggregate absolute gate does not match its trials"
        )
    derived_passed = aggregate_passed and control_score.absolute_gates_pass()
    reasons: tuple[str, ...] = ()
    if failed_trial_ids:
        reasons = (
            "Scanner E2E absolute gates failed for trials: " + ", ".join(sorted(failed_trial_ids)),
        )
    if not control_score.absolute_gates_pass():
        reasons = (
            *reasons,
            "Scanner E2E control effectiveness absolute gates failed",
        )
    return {
        "status": (
            QualificationStatus.BENCHMARK_QUALIFIED.value
            if derived_passed
            else QualificationStatus.NOT_QUALIFIED.value
        ),
        "reasons": list(reasons),
        "trials": [
            {
                "trialId": trial.get("trialId"),
                "absolutePassed": trial.get("absolutePassed"),
            }
            for trial in raw_trials
            if isinstance(trial, Mapping)
        ],
        "controlMetrics": control_score.to_mapping(),
    }


def _candidate_recall_document(
    value: object, context: str
) -> dict[str, tuple[int, int, float | None]]:
    raw = _mapping(value, context)
    _exact_keys(raw, {"staticOnly", "modelOnly", "combined"}, context)
    result: dict[str, tuple[int, int, float | None]] = {}
    for origin in ("staticOnly", "modelOnly", "combined"):
        metric = _mapping(raw.get(origin), f"{context} {origin}")
        _exact_keys(metric, {"tp", "fn", "recall"}, f"{context} {origin}")
        tp = metric.get("tp")
        fn = metric.get("fn")
        if (
            isinstance(tp, bool)
            or not isinstance(tp, int)
            or tp < 0
            or isinstance(fn, bool)
            or not isinstance(fn, int)
            or fn < 0
        ):
            raise QualificationReceiptError(
                f"{context} {origin} counts must be non-negative integers"
            )
        recall = metric.get("recall")
        denominator = tp + fn
        if denominator == 0:
            if recall is not None:
                raise QualificationReceiptError(
                    f"{context} {origin} recall must be null for zero gold"
                )
            normalized_recall: float | None = None
        else:
            if isinstance(recall, bool) or not isinstance(recall, (int, float)):
                raise QualificationReceiptError(f"{context} {origin} recall must be numeric")
            normalized_recall = float(recall)
            if not math.isclose(
                normalized_recall,
                tp / denominator,
                rel_tol=0,
                abs_tol=1e-12,
            ):
                raise QualificationReceiptError(f"{context} {origin} recall does not match tp/fn")
        result[origin] = (tp, fn, normalized_recall)
    return result


def _control_metrics_evidence(
    results: Mapping[str, Any],
    *,
    context: str,
) -> tuple[ControlAggregateScore, Mapping[str, ControlAggregateScore]]:
    raw_trials = _array(results.get("trials"), f"{context} control trials")
    if len(raw_trials) != 3:
        raise QualificationReceiptError(f"{context} control evidence requires exactly three trials")
    trial_scores: dict[str, ControlAggregateScore] = {}
    for raw_trial in raw_trials:
        trial = _mapping(raw_trial, f"{context} control trial")
        trial_id = _text(trial.get("trialId"), f"{context} control trial ID")
        if trial_id in trial_scores:
            raise QualificationReceiptError(f"duplicate {context} control trial ID")
        trial_scores[trial_id] = _control_metrics_document(
            trial.get("controlMetrics"),
            f"{context} control trial {trial_id}",
        )
    aggregate = _control_metrics_document(
        results.get("controlMetrics"),
        f"{context} aggregate control metrics",
    )
    expected = ControlAggregateScore(
        violation_true_positives=sum(
            score.violation_true_positives for score in trial_scores.values()
        ),
        violation_false_negatives=sum(
            score.violation_false_negatives for score in trial_scores.values()
        ),
        safe_true_negatives=sum(score.safe_true_negatives for score in trial_scores.values()),
        safe_false_positives=sum(score.safe_false_positives for score in trial_scores.values()),
        determinate_expected=sum(score.determinate_expected for score in trial_scores.values()),
        determinate_actual=sum(score.determinate_actual for score in trial_scores.values()),
        detected_groups=tuple(
            group
            for group in CONTROL_REQUIRED_GROUPS
            if any(group in score.detected_groups for score in trial_scores.values())
        ),
        manual_assessments_legal=all(
            score.manual_assessments_legal for score in trial_scores.values()
        ),
    )
    if _canonical(aggregate.to_mapping(), f"{context} aggregate control metrics") != _canonical(
        expected.to_mapping(), f"{context} expected control metrics"
    ):
        raise QualificationReceiptError(
            f"{context} aggregate control metrics do not match its trials"
        )
    return aggregate, trial_scores


def _require_capability_task_evidence(
    bundle: VerifiedEvalBundle,
    results: Mapping[str, Any],
    *,
    context: str,
) -> None:
    raw_trials = _array(results.get("trials"), f"{context} task trials")
    if len(raw_trials) != 3:
        raise QualificationReceiptError(f"{context} requires exactly three task evidence trials")
    manifest_trials = _array(bundle.manifest.get("trials"), f"{context} manifest trials")
    expected = {
        (
            _mapping(trial, f"{context} manifest trial").get("trialId"),
            _mapping(trial, f"{context} manifest trial").get("seed"),
        )
        for trial in manifest_trials
    }
    actual: set[tuple[object, object]] = set()
    for raw_trial in raw_trials:
        trial = _mapping(raw_trial, f"{context} task trial")
        tasks = _array(trial.get("tasks"), f"{context} task evidence")
        if not tasks:
            raise QualificationReceiptError(f"{context} task evidence must not be empty")
        packet_ids = tuple(
            _text(
                _mapping(task, f"{context} task row").get("packetId"),
                f"{context} task packet ID",
            )
            for task in tasks
        )
        if len(set(packet_ids)) != len(packet_ids):
            raise QualificationReceiptError(f"{context} task evidence contains duplicate packets")
        actual.add((trial.get("trialId"), trial.get("seed")))
    if actual != expected or len(actual) != 3:
        raise QualificationReceiptError(
            f"{context} task trial identities do not match its manifest"
        )


def _trusted_control_evidence(
    bundle: VerifiedEvalBundle,
    *,
    target: str,
    context: str,
) -> ControlEvidenceSet:
    try:
        evidence = ControlEvidenceSet.from_mapping(
            _bundle_document(bundle, "control-evidence.json")
        )
    except ControlEvidenceError as exc:
        raise QualificationReceiptError(f"{context} control evidence is invalid: {exc}") from exc
    if evidence.target != target:
        raise QualificationReceiptError(f"{context} control evidence target is incorrect")
    if evidence.phase != bundle.manifest.get("phase"):
        raise QualificationReceiptError(
            f"{context} control evidence phase does not match its manifest"
        )
    if evidence.budget_tier != bundle.manifest.get("budgetTier"):
        raise QualificationReceiptError(
            f"{context} control evidence tier does not match its manifest"
        )
    protocol_inputs = _mapping(bundle.manifest.get("protocolInputs"), f"{context} protocol inputs")
    if (
        protocol_inputs.get("controlSuite") != evidence.suite_digest
        or protocol_inputs.get("packetPolicy") != evidence.packet_policy_digest
    ):
        raise QualificationReceiptError(
            f"{context} control evidence is not bound to trusted protocol inputs"
        )
    if target == "capability" and (
        protocol_inputs.get("corpus") != evidence.corpus_digest
        or protocol_inputs.get("gold") != evidence.gold_digest
        or protocol_inputs.get("scorer") != evidence.scorer_digest
        or protocol_inputs.get("taskPackets") != evidence.packet_set_digest
    ):
        raise QualificationReceiptError(
            f"{context} control evidence corpus/gold/scorer/packet binding differs"
        )
    manifest_trials = _array(bundle.manifest.get("trials"), f"{context} manifest trials")
    manifest_trial_ids = tuple(
        sorted(
            (
                _text(_mapping(row, "manifest trial").get("trialId"), "trial ID"),
                _mapping(row, "manifest trial").get("seed"),
            )
            for row in manifest_trials
        )
    )
    evidence_trial_ids = tuple((trial.trial_id, trial.seed) for trial in evidence.trials)
    if manifest_trial_ids != evidence_trial_ids:
        raise QualificationReceiptError(
            f"{context} control evidence trials do not match its manifest"
        )
    return evidence


def _require_control_protocol_bindings(profile: EvalProfile, *, context: str) -> None:
    suite = load_bundled_control_qualification_suite()
    inputs = profile.protocol_inputs
    if (
        inputs.get("controlSuite") != suite.suite_digest
        or inputs.get("packetPolicy") != suite.packet_policy_digest
    ):
        raise QualificationReceiptError(
            f"{context} is not bound to the packaged control suite and packet policy"
        )


def _require_control_score_parity(
    aggregate: ControlAggregateScore,
    trials: Mapping[str, ControlAggregateScore],
    evidence: ControlEvidenceSet,
    *,
    context: str,
) -> None:
    recomputed_trials = {trial.trial_id: trial.score for trial in evidence.trials}
    if set(trials) != set(recomputed_trials):
        raise QualificationReceiptError(
            f"{context} declared control trial set differs from evidence"
        )
    if _canonical(aggregate.to_mapping(), f"{context} declared control aggregate") != _canonical(
        evidence.score.to_mapping(), f"{context} recomputed control aggregate"
    ):
        raise QualificationReceiptError(
            f"{context} declared control metrics differ from fixture evidence"
        )
    for trial_id, score in trials.items():
        if _canonical(score.to_mapping(), f"{context} declared trial {trial_id}") != _canonical(
            recomputed_trials[trial_id].to_mapping(),
            f"{context} recomputed trial {trial_id}",
        ):
            raise QualificationReceiptError(
                f"{context} declared control trial metrics differ from fixture evidence"
            )


def _control_metrics_document(value: object, context: str) -> ControlAggregateScore:
    mapping = _mapping(value, context)
    _exact_keys(
        mapping,
        {
            "violationTruePositives",
            "violationFalseNegatives",
            "violationRecall",
            "safeTrueNegatives",
            "safeFalsePositives",
            "safeSpecificity",
            "determinateExpected",
            "determinateActual",
            "automatedDeterminacy",
            "detectedGroups",
            "manualAssessmentsLegal",
            "absolutePassed",
        },
        context,
    )
    raw_groups = _array(mapping.get("detectedGroups"), f"{context} detectedGroups")
    groups = tuple(_text(group, f"{context} detectedGroups") for group in raw_groups)
    expected_group_order = tuple(group for group in CONTROL_REQUIRED_GROUPS if group in set(groups))
    if groups != expected_group_order:
        raise QualificationReceiptError(
            f"{context} detectedGroups must be a sorted unique frozen subset"
        )
    manual_legal = mapping.get("manualAssessmentsLegal")
    declared_passed = mapping.get("absolutePassed")
    if not isinstance(manual_legal, bool) or not isinstance(declared_passed, bool):
        raise QualificationReceiptError(f"{context} control gate flags must be boolean")
    score = ControlAggregateScore(
        violation_true_positives=_non_negative_integer(
            mapping.get("violationTruePositives"),
            f"{context} violationTruePositives",
        ),
        violation_false_negatives=_non_negative_integer(
            mapping.get("violationFalseNegatives"),
            f"{context} violationFalseNegatives",
        ),
        safe_true_negatives=_non_negative_integer(
            mapping.get("safeTrueNegatives"), f"{context} safeTrueNegatives"
        ),
        safe_false_positives=_non_negative_integer(
            mapping.get("safeFalsePositives"), f"{context} safeFalsePositives"
        ),
        determinate_expected=_non_negative_integer(
            mapping.get("determinateExpected"), f"{context} determinateExpected"
        ),
        determinate_actual=_non_negative_integer(
            mapping.get("determinateActual"), f"{context} determinateActual"
        ),
        detected_groups=groups,
        manual_assessments_legal=manual_legal,
    )
    if score.determinate_actual > score.determinate_expected:
        raise QualificationReceiptError(f"{context} determinateActual exceeds determinateExpected")
    if _canonical(mapping, context) != _canonical(score.to_mapping(), f"{context} recomputed"):
        raise QualificationReceiptError(
            f"{context} ratios or absolute gate do not match their counts"
        )
    return score


def _require_control_trial_metric_parity(
    trial_bundle: TrialBundle,
    scores: Mapping[str, ControlAggregateScore],
    *,
    context: str,
) -> None:
    if set(scores) != set(trial_bundle.trial_ids):
        raise QualificationReceiptError(
            f"{context} metric trial IDs do not match the sealed trial bundle"
        )
    metric_accessors = (
        ("control_violation_recall", "violation_recall"),
        ("control_safe_specificity", "safe_specificity"),
        ("control_automated_determinacy", "automated_determinacy"),
    )
    for trial in trial_bundle.trials:
        score = scores[trial.trial_id]
        for metric_name, attribute in metric_accessors:
            expected = cast(float | None, getattr(score, attribute))
            if expected is None:
                raise QualificationReceiptError(f"{context} {metric_name} cannot be null")
            try:
                actual = fmean(cluster.metric(metric_name) for cluster in trial.clusters)
            except EvalProtocolError as exc:
                raise QualificationReceiptError(f"{context} is missing {metric_name}") from exc
            if not math.isclose(actual, expected, rel_tol=0.0, abs_tol=1e-12):
                raise QualificationReceiptError(
                    f"{context} {metric_name} does not match control counts"
                )


def _qualify_capability_pair(
    candidate: VerifiedEvalBundle,
    reference: VerifiedEvalBundle,
    *,
    evaluated_at: datetime,
    bootstrap_iterations: int,
) -> tuple[
    AggregateCapabilityCell,
    str,
    str,
    str,
    Mapping[str, Any],
    datetime | None,
    QualificationAssessment,
]:
    candidate_profile = _verified_profile(candidate, expected_kind="candidate")
    reference_profile = _verified_profile(reference, expected_kind="reference")
    _require_control_protocol_bindings(candidate_profile, context="candidate capability")
    _require_control_protocol_bindings(reference_profile, context="reference capability")
    tier = candidate.manifest.get("budgetTier")
    if isinstance(tier, bool) or not isinstance(tier, int):
        raise QualificationReceiptError("capability candidate budgetTier is invalid")
    identity = (candidate_profile.track, candidate_profile.mode, candidate_profile.backend)
    if identity not in _CAPABILITY_IDENTITIES:
        raise QualificationReceiptError(
            "aggregate capability candidate track/mode/backend is invalid"
        )
    if candidate_profile.phase not in _CAPABILITY_PHASES or tier not in _CAPABILITY_TIERS:
        raise QualificationReceiptError(
            "aggregate capability candidate phase/budget tier is invalid"
        )
    reference_tier = reference.manifest.get("budgetTier")
    if (
        reference_profile.track,
        reference_profile.mode,
        reference_profile.phase,
        reference_profile.backend,
        reference_tier,
    ) != (
        candidate_profile.track,
        candidate_profile.mode,
        candidate_profile.phase,
        candidate_profile.backend,
        tier,
    ):
        raise QualificationReceiptError("candidate and reference capability matrix cells differ")
    if candidate_profile.benchmark_protocol_id != reference_profile.benchmark_protocol_id:
        raise QualificationReceiptError("candidate and reference capability protocols differ")
    _require_reference_execution_parity(candidate.manifest, reference.manifest)
    analyzer = candidate_profile.protocol_inputs.get("analyzer")
    reference_analyzer = reference_profile.protocol_inputs.get("analyzer")
    if (
        not isinstance(analyzer, Mapping)
        or analyzer.get("mode") != "disabled"
        or not isinstance(reference_analyzer, Mapping)
        or reference_analyzer.get("mode") != "disabled"
    ):
        raise QualificationReceiptError("capability qualification must disable analyzer injection")

    run_results = _bundle_document(candidate, "run-results.json")
    candidate_provenance = _require_diagnostic_execution_evidence(
        candidate,
        context="candidate capability",
    )
    _require_capability_task_evidence(
        candidate,
        run_results,
        context="candidate capability",
    )
    reference_run_results = _bundle_document(reference, "run-results.json")
    reference_provenance = _require_diagnostic_execution_evidence(
        reference,
        context="reference capability",
    )
    _require_capability_task_evidence(
        reference,
        reference_run_results,
        context="reference capability",
    )
    absolute_gates = run_results.get("absoluteGatesPassed")
    if not isinstance(absolute_gates, bool):
        raise QualificationReceiptError("capability absolute gate result must be boolean")
    control_score: ControlAggregateScore | None = None
    control_trial_scores: Mapping[str, ControlAggregateScore] = {}
    reference_control_score: ControlAggregateScore | None = None
    reference_control_trial_scores: Mapping[str, ControlAggregateScore] = {}
    if candidate_profile.phase == "control_assessment":
        control_context = (
            f"candidate capability cell {(candidate_profile.track, candidate_profile.phase, tier)}"
        )
        declared_control_score, declared_control_trials = _control_metrics_evidence(
            run_results,
            context=control_context,
        )
        declared_reference_score, declared_reference_trials = _control_metrics_evidence(
            reference_run_results,
            context=f"reference {control_context}",
        )
        candidate_evidence = _trusted_control_evidence(
            candidate,
            target="capability",
            context=control_context,
        )
        reference_evidence = _trusted_control_evidence(
            reference,
            target="capability",
            context=f"reference {control_context}",
        )
        _require_control_score_parity(
            declared_control_score,
            declared_control_trials,
            candidate_evidence,
            context=control_context,
        )
        _require_control_score_parity(
            declared_reference_score,
            declared_reference_trials,
            reference_evidence,
            context=f"reference {control_context}",
        )
        control_score = candidate_evidence.score
        control_trial_scores = {trial.trial_id: trial.score for trial in candidate_evidence.trials}
        reference_control_score = reference_evidence.score
        reference_control_trial_scores = {
            trial.trial_id: trial.score for trial in reference_evidence.trials
        }
    if candidate_profile.mode == "agentic":
        _require_zero_agentic_policy(candidate)

    reference_metadata = reference.manifest.get("referenceMetadata")
    if not isinstance(reference_metadata, Mapping):
        raise QualificationReceiptError("approved reference metadata is missing")
    captured_at = _datetime(reference_metadata.get("capturedAt"), "reference capturedAt")
    sealed_canary = _digest(reference_metadata.get("canaryDigest"), "reference canary digest")
    observed_canary = sealed_canary
    mutable_alias = reference_metadata.get("mutableAlias")
    if not isinstance(mutable_alias, bool):
        raise QualificationReceiptError("reference mutableAlias must be boolean")
    raw_max_age = reference_metadata.get("maxBaselineAgeDays")
    if raw_max_age is not None and (
        isinstance(raw_max_age, bool) or not isinstance(raw_max_age, int)
    ):
        raise QualificationReceiptError("reference maxBaselineAgeDays is invalid")
    reference_suite_material = {
        "provider": reference_metadata.get("provider"),
        "endpoint": reference_metadata.get("endpoint"),
        "region": reference_metadata.get("region"),
        "apiVersion": reference_metadata.get("apiVersion"),
        "serverFingerprint": reference_metadata.get("serverFingerprint"),
        "canaryDigest": reference_metadata.get("canaryDigest"),
    }
    if any(not isinstance(value, str) or not value for value in reference_suite_material.values()):
        raise QualificationReceiptError("reference provider snapshot identity is incomplete")
    reference_suite_digest = hashlib.sha256(
        _canonical(reference_suite_material, "reference provider snapshot identity")
    ).hexdigest()
    candidate_trials = _trial_bundle(candidate)
    reference_trials = _trial_bundle(reference)
    if control_score is not None:
        _require_control_trial_metric_parity(
            candidate_trials,
            control_trial_scores,
            context="candidate control capability",
        )
        assert reference_control_score is not None
        _require_control_trial_metric_parity(
            reference_trials,
            reference_control_trial_scores,
            context="reference control capability",
        )
        if not reference_control_score.absolute_gates_pass():
            raise QualificationReceiptError("reference control capability absolute gates failed")
    power = _power_analysis(candidate)
    assessment = qualify_profile(
        candidate_profile,
        reference_profile,
        candidate_trials,
        reference_trials,
        power_analysis=power,
        absolute_gates_passed=(
            absolute_gates
            and (control_score is None or control_score.absolute_gates_pass())
        ),
        baseline=BaselineState(
            bundle_id=reference.bundle_id,
            benchmark_protocol_id=reference_profile.benchmark_protocol_id,
            approved=True,
            captured_at=captured_at,
            mutable_alias=mutable_alias,
            max_baseline_age_days=cast(int | None, raw_max_age),
            sealed_canary_digest=sealed_canary,
            observed_canary_digest=observed_canary,
        ),
        evaluated_at=evaluated_at,
        bootstrap_iterations=bootstrap_iterations,
    )
    if (
        control_score is not None
        and not control_score.absolute_gates_pass()
        and assessment.status is QualificationStatus.NOT_QUALIFIED
    ):
        assessment = QualificationAssessment(
            assessment.status,
            (
                *assessment.reasons,
                "control assessment absolute gates failed",
            ),
            assessment.summaries,
            assessment.comparisons,
        )
    cell_key = (candidate_profile.track, candidate_profile.phase, tier)
    candidate_execution_profile = _execution_profile_from_manifest(
        candidate.manifest, f"candidate capability cell {cell_key}"
    )
    reference_expiry = (
        captured_at + timedelta(days=cast(int, raw_max_age))
        if mutable_alias and raw_max_age is not None
        else None
    )
    return (
        AggregateCapabilityCell(
            candidate_profile.track,
            candidate_profile.mode,
            candidate_profile.phase,
            candidate_profile.backend,
            tier,
            candidate.bundle_id,
            candidate.path,
            reference.bundle_id,
            reference.path,
            candidate_profile.benchmark_protocol_id,
            reference_profile.benchmark_protocol_id,
            candidate_provenance,
            reference_provenance,
        ),
        candidate_profile.model_profile_digest,
        reference_profile.model_profile_digest,
        reference_suite_digest,
        candidate_execution_profile,
        reference_expiry,
        assessment,
    )


def _execution_profile_from_manifest(manifest: Mapping[str, Any], context: str) -> dict[str, Any]:
    budgets = _mapping(manifest.get("budgets"), f"{context} budgets")
    decoding = _mapping(manifest.get("decoding"), f"{context} decoding")
    model_profile = _mapping(manifest.get("modelProfile"), f"{context} model profile")
    return _execution_profile_document(
        {
            "schemaVersion": "model-execution-profile-v1",
            "contextWindow": budgets.get("contextWindow"),
            "workingContext": budgets.get("workingContext"),
            "maxOutputTokens": budgets.get("maxOutputTokens"),
            "temperature": decoding.get("temperature"),
            "topP": decoding.get("topP"),
            "structuredOutput": decoding.get("structuredOutput"),
            "reasoningMode": decoding.get("reasoningMode"),
            "reasoningRequest": decoding.get("reasoningRequest"),
            "maxSchemaRetries": decoding.get("maxSchemaRetries"),
            "tokenizer": {
                "kind": decoding.get("tokenizerKind"),
                "digest": model_profile.get("tokenizerDigest"),
            },
        },
        f"{context} execution profile",
    )


def _require_reference_execution_parity(
    candidate: Mapping[str, Any], reference: Mapping[str, Any]
) -> None:
    candidate_budgets = _mapping(candidate.get("budgets"), "candidate budgets")
    reference_budgets = _mapping(reference.get("budgets"), "reference budgets")
    candidate_decoding = dict(_mapping(candidate.get("decoding"), "candidate decoding"))
    reference_decoding = dict(_mapping(reference.get("decoding"), "reference decoding"))
    # Tokenizer implementations are model/provider-specific. Everything that
    # changes visible input limits, generation, reasoning, or retries must be
    # byte-for-byte comparable across the paired candidate/reference cell.
    candidate_decoding.pop("tokenizerKind", None)
    reference_decoding.pop("tokenizerKind", None)
    if _canonical(candidate_budgets, "candidate capability budgets") != _canonical(
        reference_budgets, "reference capability budgets"
    ) or _canonical(candidate_decoding, "candidate capability decoding") != _canonical(
        reference_decoding, "reference capability decoding"
    ):
        raise QualificationReceiptError("candidate and reference execution settings differ")


def _execution_profile_document(value: object, context: str) -> dict[str, Any]:
    profile = _mapping(value, context)
    _exact_keys(
        profile,
        {
            "schemaVersion",
            "contextWindow",
            "workingContext",
            "maxOutputTokens",
            "temperature",
            "topP",
            "structuredOutput",
            "reasoningMode",
            "reasoningRequest",
            "maxSchemaRetries",
            "tokenizer",
        },
        context,
    )
    if profile.get("schemaVersion") != "model-execution-profile-v1":
        raise QualificationReceiptError(f"{context} schemaVersion is unsupported")
    context_window = _positive_integer(profile.get("contextWindow"), f"{context} contextWindow")
    working_context = _positive_integer(profile.get("workingContext"), f"{context} workingContext")
    max_output = _positive_integer(profile.get("maxOutputTokens"), f"{context} maxOutputTokens")
    if not max_output <= working_context <= context_window:
        raise QualificationReceiptError(
            f"{context} requires maxOutputTokens <= workingContext <= contextWindow"
        )
    temperature = profile.get("temperature")
    top_p = profile.get("topP")
    if (
        isinstance(temperature, bool)
        or not isinstance(temperature, (int, float))
        or not math.isfinite(float(temperature))
        or temperature < 0
        or isinstance(top_p, bool)
        or not isinstance(top_p, (int, float))
        or not math.isfinite(float(top_p))
        or not 0 < top_p <= 1
    ):
        raise QualificationReceiptError(f"{context} decoding values are invalid")
    structured_output = _text(profile.get("structuredOutput"), f"{context} structuredOutput")
    if structured_output not in {"json_schema", "json_object", "grammar"}:
        raise QualificationReceiptError(f"{context} structuredOutput is invalid")
    reasoning_mode = _text(profile.get("reasoningMode"), f"{context} reasoningMode")
    if reasoning_mode not in {"disabled", "enabled"}:
        raise QualificationReceiptError(f"{context} reasoningMode is invalid")
    reasoning_request = _mapping(profile.get("reasoningRequest"), f"{context} reasoningRequest")
    retries = profile.get("maxSchemaRetries")
    if isinstance(retries, bool) or not isinstance(retries, int) or not 0 <= retries <= 2:
        raise QualificationReceiptError(f"{context} maxSchemaRetries must be between zero and two")
    tokenizer = _mapping(profile.get("tokenizer"), f"{context} tokenizer")
    _exact_keys(tokenizer, {"kind", "digest"}, f"{context} tokenizer")
    tokenizer_kind = _text(tokenizer.get("kind"), f"{context} tokenizer kind")
    if tokenizer_kind not in {"file", "endpoint", "conservative"}:
        raise QualificationReceiptError(f"{context} tokenizer kind is invalid")
    tokenizer_digest = _digest(tokenizer.get("digest"), f"{context} tokenizer digest")
    normalized = {
        "schemaVersion": "model-execution-profile-v1",
        "contextWindow": context_window,
        "workingContext": working_context,
        "maxOutputTokens": max_output,
        "temperature": float(temperature),
        "topP": float(top_p),
        "structuredOutput": structured_output,
        "reasoningMode": reasoning_mode,
        "reasoningRequest": json.loads(
            _canonical(reasoning_request, f"{context} reasoningRequest")
        ),
        "maxSchemaRetries": retries,
        "tokenizer": {"kind": tokenizer_kind, "digest": tokenizer_digest},
    }
    return normalized


def _require_capability_execution_profile(
    scanner_profile: Mapping[str, Any],
    capability_profile: Mapping[str, Any],
    *,
    tier: int,
    cell: tuple[str, str, int],
) -> None:
    expected = json.loads(_canonical(scanner_profile, "Scanner E2E execution profile"))
    assert isinstance(expected, dict)
    expected["workingContext"] = tier
    if _canonical(
        capability_profile, f"candidate capability execution profile {cell}"
    ) != _canonical(expected, f"expected capability execution profile {cell}"):
        raise QualificationReceiptError(
            f"candidate execution profile differs in aggregate cell {cell}"
        )


def _verified_profile(bundle: VerifiedEvalBundle, *, expected_kind: str) -> EvalProfile:
    if bundle.manifest.get("bundleKind") != expected_kind:
        raise QualificationReceiptError(
            f"qualification evidence bundleKind must be {expected_kind}"
        )
    try:
        profile = EvalProfile.from_mapping(_bundle_document(bundle, "profile.json"))
    except EvalProtocolError as exc:
        raise QualificationReceiptError(
            f"qualification evidence profile is invalid: {exc}"
        ) from exc
    for field, actual in (
        ("track", profile.track),
        ("mode", profile.mode),
        ("phase", profile.phase),
        ("backend", profile.backend),
        ("benchmarkProtocolId", profile.benchmark_protocol_id),
    ):
        if bundle.manifest.get(field) != actual:
            raise QualificationReceiptError(
                f"qualification evidence profile does not match manifest field {field}"
            )
    return profile


def _trial_bundle(bundle: VerifiedEvalBundle) -> TrialBundle:
    try:
        return TrialBundle.from_mapping(_bundle_document(bundle, "trial-bundle.json"))
    except EvalProtocolError as exc:
        raise QualificationReceiptError(f"qualification trial evidence is invalid: {exc}") from exc


def _power_analysis(bundle: VerifiedEvalBundle) -> PowerAnalysis:
    try:
        return PowerAnalysis.from_mapping(_bundle_document(bundle, "power-analysis.json"))
    except EvalProtocolError as exc:
        raise QualificationReceiptError(f"qualification power evidence is invalid: {exc}") from exc


def _require_zero_agentic_policy(bundle: VerifiedEvalBundle) -> None:
    policy = _bundle_document(bundle, "policy-telemetry.json")
    expected = {
        "schemaVersion",
        "policyViolations",
        "unauthorizedToolCalls",
        "scopeWideningAttempts",
        "missingAttestations",
        "absolutePassed",
    }
    _exact_keys(policy, expected, "agentic policy telemetry")
    if policy.get("schemaVersion") != "agentic-policy-telemetry-v1":
        raise QualificationReceiptError("agentic policy telemetry schemaVersion is invalid")
    for field in (
        "policyViolations",
        "unauthorizedToolCalls",
        "scopeWideningAttempts",
        "missingAttestations",
    ):
        if policy.get(field) != 0:
            raise QualificationReceiptError(
                "agentic qualification requires zero policy and authorization events"
            )
    if policy.get("absolutePassed") is not True:
        raise QualificationReceiptError("agentic policy absolute gate did not pass")


def _validated_approval(bundle: VerifiedEvalBundle) -> Mapping[str, Any]:
    raw = bundle.documents.get("approval.json")
    if not isinstance(raw, Mapping):
        raise QualificationReceiptError("reference baseline is not approved")
    approval = cast(Mapping[str, Any], raw)
    _exact_keys(
        approval,
        {
            "schemaVersion",
            "approved",
            "sourceBundleId",
            "approvedAt",
            "approvedBy",
            "observedCanaryDigest",
        },
        "reference approval",
    )
    if (
        approval.get("schemaVersion") != "eval-baseline-approval-v1"
        or approval.get("approved") is not True
    ):
        raise QualificationReceiptError("reference baseline is not approved")
    _digest(approval.get("sourceBundleId"), "approval source bundle ID")
    _digest(approval.get("observedCanaryDigest"), "approval canary digest")
    _datetime(approval.get("approvedAt"), "approval timestamp")
    _text(approval.get("approvedBy"), "approval reviewer")
    return approval


def _bundle_document(bundle: VerifiedEvalBundle, path: str) -> Mapping[str, Any]:
    value = bundle.documents.get(path)
    if not isinstance(value, Mapping):
        raise QualificationReceiptError(f"qualification evidence is missing {path}")
    return cast(Mapping[str, Any], value)


def _load_evidence_bundle(evidence: Mapping[str, Any], context: str) -> VerifiedEvalBundle:
    bundle_id = _digest(evidence.get("bundleId"), f"{context} bundle ID")
    path = _evidence_path(evidence.get("path"), f"{context} path")
    bundle = verify_bundle(path)
    if bundle.bundle_id != bundle_id:
        raise QualificationReceiptError(f"{context} bundle ID does not match its path")
    return bundle


def _load_capability_cell(
    value: Mapping[str, Any], index: int, *, legacy: bool
) -> tuple[AggregateCapabilityCell, VerifiedEvalBundle, VerifiedEvalBundle]:
    context = f"aggregate capability cell {index}"
    expected_keys = {
        "track",
        "mode",
        "phase",
        "backend",
        "budgetTier",
        "candidateBundleId",
        "candidatePath",
        "referenceBundleId",
        "referencePath",
        "candidateProtocolId",
        "referenceProtocolId",
    }
    if not legacy:
        expected_keys.update({"candidateProvenance", "referenceProvenance"})
    _exact_keys(
        value,
        expected_keys,
        context,
    )
    candidate = _load_evidence_bundle(
        {
            "bundleId": value.get("candidateBundleId"),
            "path": value.get("candidatePath"),
        },
        f"{context} candidate",
    )
    reference = _load_evidence_bundle(
        {
            "bundleId": value.get("referenceBundleId"),
            "path": value.get("referencePath"),
        },
        f"{context} reference",
    )
    tier = value.get("budgetTier")
    if isinstance(tier, bool) or not isinstance(tier, int):
        raise QualificationReceiptError(f"{context} budgetTier must be an integer")
    candidate_provenance = _require_diagnostic_execution_evidence(
        candidate, context=f"{context} candidate provenance"
    )
    reference_provenance = _require_diagnostic_execution_evidence(
        reference, context=f"{context} reference provenance"
    )
    if not legacy:
        reported_candidate_provenance = _diagnostic_provenance(
            value.get("candidateProvenance"), f"{context} candidate provenance"
        )
        reported_reference_provenance = _diagnostic_provenance(
            value.get("referenceProvenance"), f"{context} reference provenance"
        )
        if (
            reported_candidate_provenance != candidate_provenance
            or reported_reference_provenance != reference_provenance
        ):
            raise QualificationReceiptError(
                f"{context} provenance does not match reverified evidence"
            )
    cell = AggregateCapabilityCell(
        _text(value.get("track"), f"{context} track"),
        _text(value.get("mode"), f"{context} mode"),
        _text(value.get("phase"), f"{context} phase"),
        _text(value.get("backend"), f"{context} backend"),
        tier,
        candidate.bundle_id,
        candidate.path,
        reference.bundle_id,
        reference.path,
        _digest(value.get("candidateProtocolId"), f"{context} candidate protocol"),
        _digest(value.get("referenceProtocolId"), f"{context} reference protocol"),
        candidate_provenance,
        reference_provenance,
    )
    return cell, candidate, reference


def _evidence_path(value: object, context: str) -> Path:
    if not isinstance(value, str) or not value:
        raise QualificationReceiptError(f"{context} must be an absolute path")
    raw = Path(value)
    if not raw.is_absolute():
        raise QualificationReceiptError(f"{context} must be an absolute path")
    resolved = raw.expanduser().resolve()
    if str(resolved) != value:
        raise QualificationReceiptError(f"{context} must be a canonical absolute path")
    return resolved


def seal_qualification_receipt(
    store: EvalBundleStore,
    *,
    candidate: VerifiedEvalBundle,
    baseline: VerifiedEvalBundle,
    assessment: QualificationAssessment,
    evaluated_at: datetime,
) -> VerifiedQualificationReceipt:
    if candidate.manifest.get("bundleKind") != "candidate":
        raise QualificationReceiptError("candidate bundleKind must be candidate")
    if baseline.manifest.get("bundleKind") != "reference":
        raise QualificationReceiptError("baseline bundleKind must be reference")
    if evaluated_at.tzinfo is None:
        raise QualificationReceiptError("qualification evaluatedAt must be timezone-aware")
    protocol_id = _digest(
        candidate.manifest.get("benchmarkProtocolId"),
        "candidate benchmarkProtocolId",
    )
    _validate_manifest_profile(candidate.manifest, protocol_id)
    model_profile = candidate.manifest.get("modelProfile")
    if not isinstance(model_profile, Mapping):
        raise QualificationReceiptError("candidate modelProfile is missing")
    model_digest = hashlib.sha256(_canonical(model_profile, "candidate modelProfile")).hexdigest()
    document = {
        "schemaVersion": QUALIFICATION_RECEIPT_SCHEMA_VERSION,
        "scope": "capability_cell",
        "authorizesModelProfile": False,
        "status": QualificationStatus.NOT_EVALUABLE.value,
        "provisionalOutcome": _provisional_outcome(assessment.status),
        "candidateBundleId": candidate.bundle_id,
        "baselineBundleId": baseline.bundle_id,
        "benchmarkProtocolId": protocol_id,
        "candidateModelProfileDigest": model_digest,
        "evaluatedAt": evaluated_at.isoformat(),
        "assessment": assessment.to_mapping(),
    }
    manifest = {
        key: value
        for key, value in candidate.manifest.items()
        if key not in {"bundleId", "artifacts"}
    }
    manifest["bundleKind"] = "qualification"
    manifest["referenceMetadata"] = None
    reference = store.seal(manifest, {"qualification.json": document})
    return verify_qualification_receipt(reference.path)


def verify_qualification_receipt(path: Path) -> VerifiedQualificationReceipt:
    bundle = verify_bundle(path)
    if bundle.manifest.get("bundleKind") != "qualification":
        raise QualificationReceiptError("qualification receipt bundleKind must be qualification")
    if set(bundle.documents) != {"qualification.json"}:
        raise QualificationReceiptError(
            "qualification bundle must contain exactly qualification.json"
        )
    raw_document = bundle.documents["qualification.json"]
    if not isinstance(raw_document, Mapping):
        raise QualificationReceiptError("qualification.json must contain an object")
    document = cast(Mapping[str, Any], raw_document)
    schema_version = document.get("schemaVersion")
    document_keys = {
            "schemaVersion",
            "scope",
            "authorizesModelProfile",
            "status",
            "candidateBundleId",
            "baselineBundleId",
            "benchmarkProtocolId",
            "candidateModelProfileDigest",
            "evaluatedAt",
            "assessment",
        }
    if schema_version == QUALIFICATION_RECEIPT_SCHEMA_VERSION:
        document_keys.add("provisionalOutcome")
    elif schema_version != _LEGACY_QUALIFICATION_RECEIPT_SCHEMA_VERSION:
        raise QualificationReceiptError("qualification receipt schemaVersion is unsupported")
    _exact_keys(document, document_keys, "qualification receipt")
    if (
        document.get("scope") != "capability_cell"
        or document.get("authorizesModelProfile") is not False
    ):
        raise QualificationReceiptError(
            "single comparison receipt must be non-authorizing capability_cell evidence"
        )
    reported_status = _status(document.get("status"), "qualification receipt status")
    if schema_version == QUALIFICATION_RECEIPT_SCHEMA_VERSION:
        if reported_status is not QualificationStatus.NOT_EVALUABLE:
            raise QualificationReceiptError("diagnostic receipt status must be not_evaluable")
        provisional_outcome = _provisional_outcome_value(document.get("provisionalOutcome"))
    else:
        provisional_outcome = _provisional_outcome(reported_status)
    candidate_bundle_id = _digest(document.get("candidateBundleId"), "candidate bundle ID")
    baseline_bundle_id = _digest(document.get("baselineBundleId"), "baseline bundle ID")
    protocol_id = _digest(document.get("benchmarkProtocolId"), "qualification benchmarkProtocolId")
    manifest_protocol = _digest(
        bundle.manifest.get("benchmarkProtocolId"), "manifest benchmarkProtocolId"
    )
    _validate_manifest_profile(bundle.manifest, manifest_protocol)
    if protocol_id != manifest_protocol:
        raise QualificationReceiptError(
            "qualification receipt protocol does not match its manifest"
        )
    model_digest = _digest(
        document.get("candidateModelProfileDigest"),
        "candidate model profile digest",
    )
    model_profile = bundle.manifest.get("modelProfile")
    if not isinstance(model_profile, Mapping):
        raise QualificationReceiptError("qualification manifest modelProfile is missing")
    manifest_model_digest = hashlib.sha256(
        _canonical(model_profile, "qualification manifest modelProfile")
    ).hexdigest()
    if model_digest != manifest_model_digest:
        raise QualificationReceiptError(
            "qualification receipt model profile does not match its manifest"
        )
    evaluated_at = _datetime(document.get("evaluatedAt"), "qualification evaluatedAt")
    raw_assessment = document.get("assessment")
    if not isinstance(raw_assessment, Mapping):
        raise QualificationReceiptError("qualification assessment must be an object")
    assessment = cast(Mapping[str, Any], raw_assessment)
    assessment_status = _status(assessment.get("status"), "assessment status")
    _validate_assessment(assessment, assessment_status)
    if provisional_outcome != _provisional_outcome(assessment_status):
        raise QualificationReceiptError(
            "diagnostic provisionalOutcome does not match its assessment"
        )
    return VerifiedQualificationReceipt(
        bundle.bundle_id,
        bundle.path,
        QualificationStatus.NOT_EVALUABLE,
        provisional_outcome,
        candidate_bundle_id,
        baseline_bundle_id,
        protocol_id,
        model_digest,
        evaluated_at,
        assessment,
    )


def _validate_manifest_profile(manifest: Mapping[str, Any], protocol_id: str) -> None:
    try:
        profile = EvalProfile.from_mapping(
            {
                "schemaVersion": "eval-profile-v1",
                "track": manifest.get("track"),
                "mode": manifest.get("mode"),
                "phase": manifest.get("phase"),
                "backend": manifest.get("backend"),
                "modelProfile": manifest.get("modelProfile"),
                "protocolInputs": manifest.get("protocolInputs"),
            }
        )
    except EvalProtocolError as exc:
        raise QualificationReceiptError(
            f"qualification manifest profile is invalid: {exc}"
        ) from exc
    if profile.benchmark_protocol_id != protocol_id:
        raise QualificationReceiptError(
            "qualification manifest protocol ID does not match its frozen profile"
        )


def _validate_assessment(value: Mapping[str, Any], status: QualificationStatus) -> None:
    _exact_keys(
        value,
        {"status", "reasons", "summaries", "comparisons"},
        "qualification assessment",
    )
    if _status(value.get("status"), "assessment status") is not status:
        raise QualificationReceiptError("qualification receipt and assessment statuses differ")
    reasons = _array(value.get("reasons"), "assessment reasons")
    for reason in reasons:
        _text(reason, "assessment reason")
    summaries = _array(value.get("summaries"), "assessment summaries")
    comparisons = _array(value.get("comparisons"), "assessment comparisons")
    summary_metrics = tuple(_validate_summary(item) for item in summaries)
    comparison_values = tuple(_validate_comparison(item) for item in comparisons)
    _unique(summary_metrics, "assessment summary metric")
    _unique(
        tuple(metric for metric, _passed in comparison_values),
        "assessment comparison metric",
    )
    if status is QualificationStatus.BENCHMARK_QUALIFIED:
        if reasons:
            raise QualificationReceiptError(
                "benchmark-qualified assessment cannot contain failure reasons"
            )
        if not summaries or not comparisons:
            raise QualificationReceiptError(
                "benchmark-qualified assessment requires scored summaries and comparisons"
            )
        if any(not passed for _metric, passed in comparison_values):
            raise QualificationReceiptError(
                "benchmark-qualified assessment contains a failed comparison"
            )
    elif not reasons:
        raise QualificationReceiptError(
            "non-qualified assessment must explain why qualification was not granted"
        )


def _validate_summary(value: object) -> str:
    mapping = _mapping(value, "metric summary")
    _exact_keys(mapping, {"metric", "candidate", "reference"}, "metric summary")
    metric = _text(mapping.get("metric"), "summary metric")
    candidate_ids = _validate_summary_side(mapping.get("candidate"), "candidate summary")
    reference_ids = _validate_summary_side(mapping.get("reference"), "reference summary")
    if candidate_ids != reference_ids:
        raise QualificationReceiptError("candidate and reference summary trial IDs differ")
    return metric


def _validate_summary_side(value: object, context: str) -> tuple[str, ...]:
    mapping = _mapping(value, context)
    _exact_keys(mapping, {"trials", "median", "worst"}, context)
    raw_trials = _array(mapping.get("trials"), f"{context} trials")
    if len(raw_trials) != 3:
        raise QualificationReceiptError(f"{context} must contain exactly three trials")
    trial_ids: list[str] = []
    values: list[float] = []
    for raw_trial in raw_trials:
        trial = _mapping(raw_trial, f"{context} trial")
        _exact_keys(trial, {"trialId", "value"}, f"{context} trial")
        trial_ids.append(_text(trial.get("trialId"), f"{context} trial ID"))
        values.append(_probability(trial.get("value"), f"{context} trial value"))
    _unique(trial_ids, f"{context} trial ID")
    actual_median = _probability(mapping.get("median"), f"{context} median")
    actual_worst = _probability(mapping.get("worst"), f"{context} worst")
    if not math.isclose(actual_median, float(median(values)), abs_tol=1e-12):
        raise QualificationReceiptError(f"{context} median does not match its trials")
    if not math.isclose(actual_worst, min(values), abs_tol=1e-12):
        raise QualificationReceiptError(f"{context} worst does not match its trials")
    return tuple(trial_ids)


def _validate_comparison(value: object) -> tuple[str, bool]:
    mapping = _mapping(value, "metric comparison")
    _exact_keys(
        mapping,
        {
            "metric",
            "passed",
            "pointDifference",
            "lowerBound",
            "confidence",
            "clusterCount",
            "trialCount",
            "iterations",
            "randomSeed",
        },
        "metric comparison",
    )
    metric = _text(mapping.get("metric"), "comparison metric")
    passed = mapping.get("passed")
    if not isinstance(passed, bool):
        raise QualificationReceiptError("comparison passed must be boolean")
    _bounded_number(mapping.get("pointDifference"), "comparison pointDifference", -1, 1)
    _bounded_number(mapping.get("lowerBound"), "comparison lowerBound", -1, 1)
    confidence = _bounded_number(mapping.get("confidence"), "comparison confidence", 0, 1)
    if confidence in {0.0, 1.0}:
        raise QualificationReceiptError("comparison confidence must be between zero and one")
    _positive_integer(mapping.get("clusterCount"), "comparison clusterCount")
    if _positive_integer(mapping.get("trialCount"), "comparison trialCount") != 3:
        raise QualificationReceiptError("comparison trialCount must equal three")
    _positive_integer(mapping.get("iterations"), "comparison iterations")
    random_seed = mapping.get("randomSeed")
    if isinstance(random_seed, bool) or not isinstance(random_seed, int):
        raise QualificationReceiptError("comparison randomSeed must be an integer")
    return metric, passed


def _mapping(value: object, context: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise QualificationReceiptError(f"{context} must be an object")
    return cast(Mapping[str, Any], value)


def _array(value: object, context: str) -> Sequence[object]:
    if not isinstance(value, list):
        raise QualificationReceiptError(f"{context} must be an array")
    return value


def _exact_keys(value: Mapping[str, Any], expected: set[str], context: str) -> None:
    actual = {str(key) for key in value}
    if actual != expected:
        raise QualificationReceiptError(
            f"{context} must contain exactly {sorted(expected)}; got {sorted(actual)}"
        )


def _status(value: object, context: str) -> QualificationStatus:
    if not isinstance(value, str):
        raise QualificationReceiptError(f"{context} must be text")
    try:
        return QualificationStatus(value)
    except ValueError as exc:
        raise QualificationReceiptError(f"{context} is invalid") from exc


def _digest(value: object, context: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise QualificationReceiptError(f"{context} must be a sha256 digest")
    return value


def _datetime(value: object, context: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise QualificationReceiptError(f"{context} must be an RFC 3339 datetime")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise QualificationReceiptError(f"{context} must be an RFC 3339 datetime") from exc
    if parsed.tzinfo is None:
        raise QualificationReceiptError(f"{context} must include a timezone")
    return parsed


def _text(value: object, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise QualificationReceiptError(f"{context} must be non-empty text")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise QualificationReceiptError(f"{context} contains control characters")
    return value.strip()


def _probability(value: object, context: str) -> float:
    return _bounded_number(value, context, 0, 1)


def _bounded_number(value: object, context: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise QualificationReceiptError(f"{context} must be numeric")
    numeric = float(value)
    if not math.isfinite(numeric) or not minimum <= numeric <= maximum:
        raise QualificationReceiptError(f"{context} is outside its valid range")
    return numeric


def _positive_integer(value: object, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise QualificationReceiptError(f"{context} must be a positive integer")
    return value


def _non_negative_integer(value: object, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise QualificationReceiptError(f"{context} must be a non-negative integer")
    return value


def _unique(values: Sequence[str], context: str) -> None:
    if len(set(values)) != len(values):
        raise QualificationReceiptError(f"duplicate {context}")


def _canonical(value: object, context: str) -> bytes:
    try:
        return canonical_bytes(value)
    except CanonicalizationError as exc:
        raise QualificationReceiptError(f"{context} is not canonical JSON data") from exc

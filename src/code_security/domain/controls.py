from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from code_security.contracts.canonical import canonical_bytes
from code_security.domain.identity import FAMILY_IDS
from code_security.domain.models import require_sha256


class ControlCatalogError(ValueError):
    """Raised when trusted control-catalog material violates its frozen contract."""


class ControlInvariantError(ValueError):
    """Raised when host-owned control state is structurally inconsistent."""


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


CONTROL_DOMAINS = frozenset(
    {
        "access-control",
        "api-security",
        "data-protection",
        "file-transfer",
        "mobile-client",
        "session-security",
        "transaction-security",
        "transport-security",
    }
)
CONTROL_PROFILES = (
    "access-control",
    "browser-session",
    "data-privacy",
    "file-exchange",
    "high-risk-transaction",
    "mobile-client",
    "transport-security",
    "web-api",
)
AUTOMATED_CONTROL_PROFILES = frozenset(
    {
        "access-control",
        "browser-session",
        "data-privacy",
        "file-exchange",
        "transport-security",
        "web-api",
    }
)

_CONTROL_ID_PATTERN = re.compile(r"^(?:AC|SE|API|TX|DP|FS|TR|MB)-[0-9]{3}$")
_DOMAIN_BY_ID_PREFIX = {
    "AC": "access-control",
    "API": "api-security",
    "DP": "data-protection",
    "FS": "file-transfer",
    "MB": "mobile-client",
    "SE": "session-security",
    "TR": "transport-security",
    "TX": "transaction-security",
}
_CWE_PATTERN = re.compile(r"^CWE-[1-9][0-9]*$")
_CATALOG_KEYS = frozenset({"version", "controls"})
_CONTROL_KEYS = frozenset(
    {
        "controlId",
        "title",
        "objective",
        "domain",
        "profileIds",
        "assessmentMode",
        "evidenceRequirements",
        "familyIds",
        "cwe",
        "detectorRuleIds",
        "sourceReferences",
    }
)
_EVIDENCE_KEYS = frozenset({"positive", "violation"})
_PROFILE_SOURCES = frozenset(
    {
        "operator_enabled",
        "operator_disabled",
        "deterministic_signal",
        "model_advisory",
        "not_detected",
    }
)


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

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> ControlCatalog:
        _require_exact_keys(value, _CATALOG_KEYS, "catalog")
        version = _required_text(value.get("version"), "catalog version")
        if version != "security-controls-v1":
            raise ControlCatalogError("catalog version must be security-controls-v1")
        raw_controls = value.get("controls")
        if (
            not isinstance(raw_controls, Sequence)
            or isinstance(raw_controls, (str, bytes, bytearray))
            or not raw_controls
        ):
            raise ControlCatalogError("catalog controls must be a non-empty array")

        controls = tuple(_definition_from_mapping(item) for item in raw_controls)
        ids = tuple(item.control_id for item in controls)
        if ids != tuple(sorted(ids)):
            raise ControlCatalogError("catalog Control IDs must be sorted")
        if len(ids) != len(set(ids)):
            raise ControlCatalogError("catalog Control IDs must be unique")

        source = _catalog_mapping(version, controls)
        return cls(
            version=version,
            controls=controls,
            digest=hashlib.sha256(canonical_bytes(source)).hexdigest(),
        )

    @property
    def by_id(self) -> Mapping[str, ControlDefinition]:
        return MappingProxyType({item.control_id: item for item in self.controls})

    def to_mapping(self) -> dict[str, Any]:
        return _catalog_mapping(self.version, self.controls)


@dataclass(frozen=True, slots=True)
class ControlProfileDecision:
    profile_id: str
    applicable: bool
    source: str
    evidence_reference: str
    evidence_digest: str
    may_prove_not_applicable: bool

    def __post_init__(self) -> None:
        if self.profile_id not in CONTROL_PROFILES:
            raise ControlInvariantError(f"unknown control profile: {self.profile_id}")
        if type(self.applicable) is not bool or type(self.may_prove_not_applicable) is not bool:
            raise ControlInvariantError("profile decision flags must be booleans")
        if self.source not in _PROFILE_SOURCES:
            raise ControlInvariantError(f"unknown profile decision source: {self.source}")
        if not self.evidence_reference.strip():
            raise ControlInvariantError("profile decision evidence must not be empty")
        try:
            object.__setattr__(self, "evidence_digest", require_sha256(self.evidence_digest))
        except ValueError as exc:
            raise ControlInvariantError("profile decision evidence digest is invalid") from exc
        if self.source == "model_advisory" and (
            not self.applicable or self.may_prove_not_applicable
        ):
            raise ControlInvariantError(
                "model advisory may only add scope and cannot prove not applicable"
            )


@dataclass(frozen=True, slots=True)
class ControlApplicabilitySnapshot:
    catalog_digest: str
    decisions: tuple[ControlProfileDecision, ...]

    def __post_init__(self) -> None:
        try:
            object.__setattr__(self, "catalog_digest", require_sha256(self.catalog_digest))
        except ValueError as exc:
            raise ControlInvariantError("applicability catalog digest is invalid") from exc
        object.__setattr__(self, "decisions", tuple(self.decisions))
        profile_ids = tuple(item.profile_id for item in self.decisions)
        if profile_ids != tuple(sorted(profile_ids)):
            raise ControlInvariantError("profile decisions must be sorted")
        if len(profile_ids) != len(set(profile_ids)):
            raise ControlInvariantError("profile decisions must be unique")
        if set(profile_ids) != set(CONTROL_PROFILES):
            raise ControlInvariantError("applicability must decide every frozen profile")

    @property
    def by_profile(self) -> Mapping[str, ControlProfileDecision]:
        return MappingProxyType({item.profile_id: item for item in self.decisions})


@dataclass(frozen=True, slots=True)
class ControlAssessment:
    control_id: str
    disposition: ControlDisposition
    reason: str
    observation_ids: tuple[str, ...] = ()
    candidate_ids: tuple[str, ...] = ()
    finding_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        try:
            _validate_control_id(self.control_id)
        except ControlCatalogError as exc:
            raise ControlInvariantError("control assessment has an invalid Control ID") from exc
        try:
            object.__setattr__(self, "disposition", ControlDisposition(self.disposition))
        except ValueError as exc:
            raise ControlInvariantError("unknown control disposition") from exc
        if not self.reason.strip():
            raise ControlInvariantError("control assessment reason must not be empty")
        for field_name in ("observation_ids", "candidate_ids", "finding_ids"):
            raw_value = tuple(getattr(self, field_name))
            if (
                any(not isinstance(item, str) or not item.strip() for item in raw_value)
                or raw_value != tuple(sorted(raw_value))
                or len(raw_value) != len(set(raw_value))
            ):
                raise ControlInvariantError(
                    f"control assessment {field_name} must be sorted, unique, non-empty text"
                )
            value = raw_value
            object.__setattr__(self, field_name, value)


@dataclass(frozen=True, slots=True)
class ControlCoverageSummary:
    total: int
    met: int
    violated: int
    not_applicable: int
    needs_follow_up: int
    not_assessed: int

    def __post_init__(self) -> None:
        values = (
            self.total,
            self.met,
            self.violated,
            self.not_applicable,
            self.needs_follow_up,
            self.not_assessed,
        )
        if any(type(value) is not int or value < 0 for value in values):
            raise ControlInvariantError("control summary counts must be non-negative integers")
        if sum(values[1:]) != self.total:
            raise ControlInvariantError("control summary counts must equal total")

    @classmethod
    def from_assessments(
        cls, assessments: Sequence[ControlAssessment]
    ) -> ControlCoverageSummary:
        counts = {disposition: 0 for disposition in ControlDisposition}
        for assessment in assessments:
            counts[assessment.disposition] += 1
        return cls(
            total=len(assessments),
            met=counts[ControlDisposition.MET],
            violated=counts[ControlDisposition.VIOLATED],
            not_applicable=counts[ControlDisposition.NOT_APPLICABLE],
            needs_follow_up=counts[ControlDisposition.NEEDS_FOLLOW_UP],
            not_assessed=counts[ControlDisposition.NOT_ASSESSED],
        )


@dataclass(frozen=True, slots=True)
class ControlCoverageSnapshot:
    catalog: ControlCatalog
    applicability: ControlApplicabilitySnapshot
    assessments: tuple[ControlAssessment, ...]
    summary: ControlCoverageSummary

    def __post_init__(self) -> None:
        if self.applicability.catalog_digest != self.catalog.digest:
            raise ControlInvariantError("control snapshot catalog digest mismatch")
        object.__setattr__(self, "assessments", tuple(self.assessments))
        control_ids = tuple(item.control_id for item in self.assessments)
        if control_ids != tuple(sorted(control_ids)):
            raise ControlInvariantError("control assessments must be sorted")
        if len(control_ids) != len(set(control_ids)):
            raise ControlInvariantError("control assessments must be unique")
        if any(control_id not in self.catalog.by_id for control_id in control_ids):
            raise ControlInvariantError("control assessment references an unknown Control ID")
        if self.summary != ControlCoverageSummary.from_assessments(self.assessments):
            raise ControlInvariantError("control summary does not match assessment rows")
        for assessment in self.assessments:
            mode = self.catalog.by_id[assessment.control_id].assessment_mode
            if (
                assessment.disposition is ControlDisposition.NOT_ASSESSED
                and mode is not ControlAssessmentMode.MANUAL_EVIDENCE
            ):
                raise ControlInvariantError("not_assessed is restricted to manual_evidence")

    @property
    def by_control(self) -> Mapping[str, ControlAssessment]:
        return MappingProxyType({item.control_id: item for item in self.assessments})

    @property
    def automatic_complete(self) -> bool:
        return all(
            assessment.disposition is not ControlDisposition.NEEDS_FOLLOW_UP
            for assessment in self.assessments
            if self.catalog.by_id[assessment.control_id].assessment_mode
            is not ControlAssessmentMode.MANUAL_EVIDENCE
        )


def _definition_from_mapping(value: object) -> ControlDefinition:
    if not isinstance(value, Mapping):
        raise ControlCatalogError("catalog control must be an object")
    _require_exact_keys(value, _CONTROL_KEYS, "control")
    evidence = value.get("evidenceRequirements")
    if not isinstance(evidence, Mapping):
        raise ControlCatalogError("control evidenceRequirements must be an object")
    _require_exact_keys(evidence, _EVIDENCE_KEYS, "evidenceRequirements")

    control_id = _required_text(value.get("controlId"), "controlId")
    _validate_control_id(control_id)
    domain = _required_text(value.get("domain"), "domain")
    if domain not in CONTROL_DOMAINS:
        raise ControlCatalogError(f"unknown control domain: {domain}")
    if _DOMAIN_BY_ID_PREFIX[control_id.split("-", maxsplit=1)[0]] != domain:
        raise ControlCatalogError("Control ID prefix must match its frozen domain")
    profiles = _sorted_unique_texts(value.get("profileIds"), "profileIds")
    if not profiles or any(profile not in CONTROL_PROFILES for profile in profiles):
        raise ControlCatalogError("control has an unknown or empty profileIds value")
    raw_mode = value.get("assessmentMode")
    if not isinstance(raw_mode, str):
        raise ControlCatalogError("control has an unknown assessmentMode")
    try:
        mode = ControlAssessmentMode(raw_mode)
    except (TypeError, ValueError) as exc:
        raise ControlCatalogError("control has an unknown assessmentMode") from exc
    if mode is not ControlAssessmentMode.MANUAL_EVIDENCE and not (
        set(profiles) & AUTOMATED_CONTROL_PROFILES
    ):
        raise ControlCatalogError("automatic control must use an automated profile")

    family_ids = _sorted_unique_texts(value.get("familyIds"), "familyIds")
    if any(family not in FAMILY_IDS for family in family_ids):
        raise ControlCatalogError("control has an unknown vulnerability family mapping")
    cwe = _sorted_unique_texts(value.get("cwe"), "cwe")
    if any(_CWE_PATTERN.fullmatch(item) is None for item in cwe):
        raise ControlCatalogError("control has an invalid CWE mapping")

    return ControlDefinition(
        control_id=control_id,
        title=_required_text(value.get("title"), "title"),
        objective=_required_text(value.get("objective"), "objective"),
        domain=domain,
        profile_ids=profiles,
        assessment_mode=mode,
        positive_evidence=_nonempty_texts(evidence.get("positive"), "positive evidence"),
        violation_evidence=_nonempty_texts(
            evidence.get("violation"), "violation evidence"
        ),
        family_ids=family_ids,
        cwe=cwe,
        detector_rule_ids=_sorted_unique_texts(
            value.get("detectorRuleIds"), "detectorRuleIds"
        ),
        source_references=_sorted_unique_texts(
            value.get("sourceReferences"), "sourceReferences", required=True
        ),
    )


def _catalog_mapping(
    version: str, controls: Sequence[ControlDefinition]
) -> dict[str, Any]:
    return {
        "version": version,
        "controls": [
            {
                "controlId": control.control_id,
                "title": control.title,
                "objective": control.objective,
                "domain": control.domain,
                "profileIds": list(control.profile_ids),
                "assessmentMode": control.assessment_mode.value,
                "evidenceRequirements": {
                    "positive": list(control.positive_evidence),
                    "violation": list(control.violation_evidence),
                },
                "familyIds": list(control.family_ids),
                "cwe": list(control.cwe),
                "detectorRuleIds": list(control.detector_rule_ids),
                "sourceReferences": list(control.source_references),
            }
            for control in controls
        ],
    }


def _require_exact_keys(
    value: Mapping[str, Any], expected: frozenset[str], label: str
) -> None:
    if set(value) != expected:
        raise ControlCatalogError(f"{label} must contain exact keys")


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ControlCatalogError(f"{label} must be non-empty canonical text")
    return value


def _sorted_unique_texts(
    value: object, label: str, *, required: bool = False
) -> tuple[str, ...]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        raise ControlCatalogError(f"{label} must be an array")
    items = tuple(_required_text(item, label) for item in value)
    if required and not items:
        raise ControlCatalogError(f"{label} must not be empty")
    if items != tuple(sorted(items)) or len(items) != len(set(items)):
        raise ControlCatalogError(f"{label} must be sorted and unique")
    return items


def _nonempty_texts(value: object, label: str) -> tuple[str, ...]:
    return _sorted_unique_texts(value, label, required=True)


def _validate_control_id(value: str) -> None:
    if _CONTROL_ID_PATTERN.fullmatch(value) is None:
        raise ControlCatalogError("Control ID must match AC|SE|API|TX|DP|FS|TR|MB-NNN")

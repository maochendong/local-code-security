from __future__ import annotations

from dataclasses import dataclass

from code_security.adapters.chunks import ChunkIndex, Symbol
from code_security.adapters.semgrep import (
    SemgrepMatch,
    SemgrepRunResult,
    candidate_identity_for_match,
)
from code_security.application.candidates import (
    CandidateLedger,
    CandidateLimitReached,
    CandidateLocation,
    CandidateRecord,
)
from code_security.application.control_assessment import (
    ControlEvidenceLocation,
    ControlObservation,
    ControlObservationKind,
)
from code_security.domain import (
    CandidateObservation,
    OriginKind,
    candidate_identity_key,
    digest_components,
)


@dataclass(frozen=True, slots=True)
class StaticIngestResult:
    candidate_ids: tuple[str, ...]
    new_candidates: int
    observations: int
    control_observations: tuple[ControlObservation, ...]


class StaticIngestIncomplete(CandidateLimitReached):
    """Candidate capacity stopped Semgrep after an accepted deterministic prefix."""

    def __init__(self, result: StaticIngestResult) -> None:
        super().__init__()
        self.result = result


def ingest_semgrep_result(
    result: SemgrepRunResult,
    *,
    scan_id: str,
    chunks: ChunkIndex,
    ledger: CandidateLedger,
    pass_id: str = "standard-pass-1",
) -> StaticIngestResult:
    candidate_ids: list[str] = []
    control_observations: list[ControlObservation] = []
    new_candidates = 0
    for match in result.matches:
        candidate, observation = _candidate_from_match(match, scan_id, chunks, pass_id)
        try:
            is_new = ledger.add(candidate, observation)
        except CandidateLimitReached as exc:
            raise StaticIngestIncomplete(
                StaticIngestResult(
                    tuple(candidate_ids),
                    new_candidates,
                    len(candidate_ids),
                    tuple(control_observations),
                )
            ) from exc
        if is_new:
            new_candidates += 1
        candidate_ids.append(candidate.candidate_id)
        for control_id in match.security.control_ids:
            control_observations.append(
                _control_observation(match, candidate.candidate_id, control_id, pass_id)
            )
    return StaticIngestResult(
        tuple(candidate_ids),
        new_candidates,
        len(result.matches),
        tuple(control_observations),
    )


def _control_observation(
    match: SemgrepMatch,
    candidate_id: str,
    control_id: str,
    task_id: str,
) -> ControlObservation:
    observation_id = "control-observation:" + digest_components(
        "static-control-observation-v1",
        match.analyzer_id,
        match.analyzer_version,
        match.rules_digest,
        match.rule_id,
        match.result_digest,
        control_id,
    )
    return ControlObservation(
        observation_id=observation_id,
        control_id=control_id,
        kind=ControlObservationKind.VIOLATION,
        rationale=(match.message.strip() or f"Semgrep rule {match.rule_id} matched")[:2000],
        locations=(
            ControlEvidenceLocation(
                path=match.path,
                start_line=match.start.line,
                end_line=match.end.line,
                role="root_control",
                digest=match.result_digest,
            ),
        ),
        task_id=task_id,
        candidate_id=candidate_id,
        accepted=True,
    )


def _candidate_from_match(
    match: SemgrepMatch,
    scan_id: str,
    chunks: ChunkIndex,
    pass_id: str,
) -> tuple[CandidateRecord, CandidateObservation]:
    symbol = _symbol_for_match(match, chunks)
    identity = candidate_identity_for_match(
        match, symbol_id=symbol.symbol_id if symbol else None
    )
    identity_key = candidate_identity_key(identity, scan_id=scan_id)
    candidate_id = f"candidate_{digest_components('candidate-id-v1', identity_key)[:24]}"
    metadata = match.security
    source = metadata.source_boundary_kind or "unknown"
    control = metadata.control_kind or "unknown"
    sink = metadata.sink_kind or "unknown"
    role = "sink" if metadata.sink_kind else "evidence"
    description = match.message.strip() or f"Semgrep rule {match.rule_id} matched"
    location = CandidateLocation(
        path=match.path,
        start_line=match.start.line,
        end_line=match.end.line,
        role=role,
        description=description,
        content_digest=match.matched_code_digest,
        symbol_id=symbol.symbol_id if symbol else None,
        symbol=symbol.qualified_name if symbol else None,
    )
    candidate = CandidateRecord(
        candidate_id=candidate_id,
        identity=identity,
        identity_key=identity_key,
        title=description[:240],
        family_id=metadata.family_id,
        cwe=metadata.cwe,
        source_boundary_kind=source,
        control_kind=control,
        sink_kind=sink,
        instance_discriminator=metadata.instance_discriminator,
        attacker_input="requires central validation of the analyzer match",
        broken_control=(
            f"potentially missing or bypassable {control}" if control != "unknown" else None
        ),
        impact=f"potential {metadata.family_id} identified by {match.rule_id}",
        locations=(location,),
    )
    observation = CandidateObservation(
        OriginKind.SEMGREP,
        f"semgrep:{match.rule_id}",
        match.syntax_anchor_digest,
        pass_id=pass_id,
    )
    return candidate, observation


def _symbol_for_match(match: SemgrepMatch, chunks: ChunkIndex) -> Symbol | None:
    candidates = [
        item
        for item in chunks.symbols_by_path().get(match.path, ())
        if item.start_line <= match.start.line <= item.end_line
        and match.end.line <= item.end_line
    ]
    if not candidates:
        return None
    return min(candidates, key=lambda item: item.end_line - item.start_line)

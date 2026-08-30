from __future__ import annotations

import hashlib
from collections.abc import Iterable

from code_security.adapters.chunks import ChunkIndex
from code_security.adapters.inventory import Inventory
from code_security.config import ControlConfig
from code_security.contracts.canonical import canonical_bytes
from code_security.contracts.resources import ResourceRegistry
from code_security.domain.controls import (
    CONTROL_PROFILES,
    ControlApplicabilitySnapshot,
    ControlCatalog,
    ControlCatalogError,
    ControlProfileDecision,
)


def load_bundled_control_catalog(resources: ResourceRegistry) -> ControlCatalog:
    """Load and validate the package-owned v1 security-control catalog."""

    try:
        return ControlCatalog.from_mapping(resources.control_catalog())
    except ControlCatalogError:
        raise
    except (TypeError, ValueError) as exc:
        raise ControlCatalogError("bundled control catalog is invalid") from exc


def resolve_control_applicability(
    catalog: ControlCatalog,
    inventory: Inventory,
    chunks: ChunkIndex,
    config: ControlConfig,
    model_profile_ids: Iterable[str] = (),
) -> ControlApplicabilitySnapshot:
    """Resolve every frozen profile without allowing model output to narrow scope."""

    if catalog.digest != hashlib.sha256(canonical_bytes(catalog.to_mapping())).hexdigest():
        raise ControlCatalogError("control catalog digest does not match its contents")
    config.validate()
    advisory = _known_profile_ids(model_profile_ids, label="model advisory")
    deterministic = _deterministic_signals(inventory, chunks)
    decisions: list[ControlProfileDecision] = []
    for profile_id in CONTROL_PROFILES:
        if profile_id in config.enabled_profiles:
            decisions.append(
                _decision(
                    profile_id,
                    applicable=True,
                    source="operator_enabled",
                    evidence=("config:controls.enabled_profiles",),
                    may_prove_not_applicable=True,
                )
            )
        elif profile_id in config.disabled_profiles:
            decisions.append(
                _decision(
                    profile_id,
                    applicable=False,
                    source="operator_disabled",
                    evidence=("config:controls.disabled_profiles",),
                    may_prove_not_applicable=True,
                )
            )
        elif profile_id in deterministic:
            decisions.append(
                _decision(
                    profile_id,
                    applicable=True,
                    source="deterministic_signal",
                    evidence=deterministic[profile_id],
                    may_prove_not_applicable=True,
                )
            )
        elif profile_id in advisory:
            decisions.append(
                _decision(
                    profile_id,
                    applicable=True,
                    source="model_advisory",
                    evidence=(f"model-advisory:{profile_id}",),
                    may_prove_not_applicable=False,
                )
            )
        else:
            decisions.append(
                _decision(
                    profile_id,
                    applicable=False,
                    source="not_detected",
                    evidence=("inventory:no-matching-host-signal",),
                    may_prove_not_applicable=True,
                )
            )
    return ControlApplicabilitySnapshot(catalog.digest, tuple(decisions))


def _known_profile_ids(values: Iterable[str], *, label: str) -> frozenset[str]:
    result = frozenset(values)
    unknown = sorted(result - set(CONTROL_PROFILES))
    if unknown:
        raise ControlCatalogError(f"{label} contains unknown profiles: {unknown}")
    return result


def _deterministic_signals(
    inventory: Inventory, chunks: ChunkIndex
) -> dict[str, tuple[str, ...]]:
    evidence: dict[str, set[str]] = {profile: set() for profile in CONTROL_PROFILES}

    for item in inventory.reviewable_files:
        path = item.path.lower()
        path_tokens = _tokens(path)
        reference = f"inventory:{item.path}"
        if path.endswith(("package.json", "requirements.txt", "pyproject.toml", "pom.xml")):
            evidence["web-api"].add(reference)
        if path_tokens & {"api", "controller", "controllers", "route", "routes", "views"}:
            evidence["web-api"].add(reference)
        if path_tokens & {"auth", "authentication", "cookie", "jwt", "login", "session"}:
            evidence["browser-session"].add(reference)
            evidence["access-control"].add(reference)
        if path_tokens & {
            "acl",
            "admin",
            "authorization",
            "permission",
            "permissions",
            "rbac",
            "role",
            "roles",
            "tenant",
        }:
            evidence["access-control"].add(reference)
        if path_tokens & {"download", "downloads", "file", "files", "media", "upload", "uploads"}:
            evidence["file-exchange"].add(reference)
        if path_tokens & {
            "customer",
            "employee",
            "identity",
            "masking",
            "pii",
            "privacy",
            "profile",
            "user",
            "users",
        }:
            evidence["data-privacy"].add(reference)
        if path_tokens & {"cert", "certificate", "crypto", "ssl", "tls"}:
            evidence["transport-security"].add(reference)
        if path_tokens & {"android", "ios", "mobile"}:
            evidence["mobile-client"].add(reference)
        if path_tokens & {"contract", "payment", "transaction", "transfer"}:
            evidence["high-risk-transaction"].add(reference)

    for chunk in chunks.chunks:
        searchable = " ".join(
            (
                chunk.path,
                chunk.symbol or "",
                chunk.summary,
                " ".join(chunk.risk_tags),
            )
        ).lower()
        tokens = _tokens(searchable)
        reference = f"chunk:{chunk.chunk_id}"
        if tokens & {"api", "controller", "express", "fastapi", "flask", "route"}:
            evidence["web-api"].add(reference)
        if tokens & {"auth", "cookie", "csrf", "jwt", "login", "session"}:
            evidence["browser-session"].add(reference)
        if tokens & {"admin", "authorization", "permission", "rbac", "role", "tenant"}:
            evidence["access-control"].add(reference)
        if tokens & {"download", "file", "filesystem", "multer", "upload"}:
            evidence["file-exchange"].add(reference)
        if tokens & {"customer", "employee", "identity", "mask", "pii", "privacy"}:
            evidence["data-privacy"].add(reference)
        if tokens & {"certificate", "https", "network", "ssl", "tls"}:
            evidence["transport-security"].add(reference)
        if tokens & {"android", "ios", "mobile", "screen"}:
            evidence["mobile-client"].add(reference)
        if tokens & {"contract", "mfa", "payment", "transaction", "transfer"}:
            evidence["high-risk-transaction"].add(reference)

    return {
        profile: tuple(sorted(references))
        for profile, references in evidence.items()
        if references
    }


def _decision(
    profile_id: str,
    *,
    applicable: bool,
    source: str,
    evidence: tuple[str, ...],
    may_prove_not_applicable: bool,
) -> ControlProfileDecision:
    canonical_evidence = tuple(sorted(set(evidence)))
    material = {
        "profileId": profile_id,
        "applicable": applicable,
        "source": source,
        "evidence": list(canonical_evidence),
        "mayProveNotApplicable": may_prove_not_applicable,
    }
    return ControlProfileDecision(
        profile_id=profile_id,
        applicable=applicable,
        source=source,
        evidence_reference=",".join(canonical_evidence),
        evidence_digest=hashlib.sha256(canonical_bytes(material)).hexdigest(),
        may_prove_not_applicable=may_prove_not_applicable,
    )


def _tokens(value: str) -> set[str]:
    normalized = value
    for separator in ("/", "\\", ".", "-", "_", ":", "@", "(", ")", ","):
        normalized = normalized.replace(separator, " ")
    return set(normalized.split())

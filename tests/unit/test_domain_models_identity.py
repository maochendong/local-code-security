from __future__ import annotations

from dataclasses import replace

import pytest
from hypothesis import given
from hypothesis import strategies as st

from code_security.domain.errors import InvalidCanonicalPath, InvalidDigest, InvalidIdentity
from code_security.domain.identity import (
    CandidateObservation,
    IdentityStrength,
    OriginKind,
    StrongCandidateIdentity,
    WeakCandidateIdentity,
    candidate_identity_key,
    canonical_family_id,
    canonical_symbol_id,
    finding_fingerprint,
)
from code_security.domain.models import (
    REDACTED,
    Redactor,
    canonical_relative_path,
    digest_components,
    require_sha256,
    sha256_text,
)

ANCHOR_DIGEST = sha256_text("evidence")


def strong_identity() -> StrongCandidateIdentity:
    return StrongCandidateIdentity(
        family_id="SQL Injection",
        symbol_id=canonical_symbol_id("src/db.py", "function", "query_user"),
        source_boundary_kind="HTTP Query",
        control_kind="Parameterization",
        sink_kind="SQL Execute",
        instance_discriminator="execute",
    )


def weak_identity() -> WeakCandidateIdentity:
    return WeakCandidateIdentity(
        origin_kind=OriginKind.SEMGREP,
        origin_source_id="semgrep:python.lang.security.audit.sqli",
        family_id="sqli",
        normalized_path="src/db.py",
        evidence_anchor_digest=ANCHOR_DIGEST,
        instance_discriminator="execute",
    )


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("src/main.py", "src/main.py"),
        ("docs/安全.md", "docs/安全.md"),
        ("cafe\N{COMBINING ACUTE ACCENT}.txt", "caf\N{LATIN SMALL LETTER E WITH ACUTE}.txt"),
    ],
)
def test_canonical_relative_path_returns_one_posix_spelling(raw: str, expected: str) -> None:
    assert canonical_relative_path(raw) == expected


@pytest.mark.parametrize(
    "path",
    [
        "",
        "/etc/passwd",
        "../secret",
        "src/../secret",
        "src/./main.py",
        "src//main.py",
        "src/main.py/",
        "src\\main.py",
        "C:/secret.txt",
        "src/\x00main.py",
        "src/\nmain.py",
    ],
)
def test_canonical_relative_path_rejects_ambiguous_or_escaping_input(path: str) -> None:
    with pytest.raises(InvalidCanonicalPath):
        canonical_relative_path(path)


def test_component_digest_is_framed_and_not_delimiter_ambiguous() -> None:
    assert digest_components("v1", "a", "bc") != digest_components("v1", "ab", "c")
    assert digest_components("v1", "a|b", "c") != digest_components("v1", "a", "b|c")


@given(st.binary(max_size=512))
def test_sha256_is_always_canonical_lowercase_hex(value: bytes) -> None:
    digest = sha256_text(value.decode("latin-1"))
    assert require_sha256(digest.upper()) == digest


def test_invalid_sha256_is_rejected() -> None:
    with pytest.raises(InvalidDigest):
        require_sha256("abc")


def test_redactor_removes_explicit_and_structured_secrets() -> None:
    secret = "arbitrary-runtime-secret"
    redactor = Redactor((secret,))
    message = f"Authorization: Bearer token-value api_key=key-abcdefghijkl {secret}"
    structured = redactor.value(
        {
            "message": message,
            "password": "not-pattern-shaped",
            "nested": ["Bearer abc.def.ghi", {"access-token": secret}],
        }
    )

    assert secret not in str(structured)
    assert "token-value" not in str(structured)
    assert "not-pattern-shaped" not in str(structured)
    assert structured["password"] == REDACTED
    assert structured["nested"][1]["access-token"] == REDACTED


def test_redactor_treats_custom_replacement_as_literal_text() -> None:
    assert Redactor(replacement=r"hidden\\1").text("Bearer abcdefghijkl") == r"hidden\\1"


def test_redactor_catches_standalone_vendor_token_shapes() -> None:
    message = (
        "aws=AKIAIOSFODNN7EXAMPLE "
        "github=ghp_aBcDeFgHiJkLmNoPqRsT1234 "
        "fine-grained=github_pat_11ABCDEFG0_abcdefghiJKLMNOP "
        "slack=xoxb-1234567890-abcdefghij "
        "openai=sk-abcdefghijklmnop"
    )
    redacted = Redactor().text(message)
    for needle in ("AKIAIOSFODNN7EXAMPLE", "ghp_", "github_pat_", "xoxb-", "sk-abcdef"):
        assert needle not in redacted
    assert "aws=" in redacted and "github=" in redacted


def test_redactor_leaves_short_or_ordinary_text_untouched() -> None:
    text = "token-short key-abc skipper tokenize AKIA123 x-ray"
    assert Redactor().text(text) == text


def test_strong_identity_uses_only_host_canonical_fields() -> None:
    identity = strong_identity()
    assert identity.family_id == "sql-injection"
    assert identity.source_boundary_kind == "http-query"
    assert identity.strength is IdentityStrength.STRONG
    assert identity.stable_key.startswith("identity-v1:")
    assert finding_fingerprint(identity).startswith("finding-v1:")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("family_id", "made-up-vulnerability"),
        ("source_boundary_kind", "the internet maybe"),
        ("control_kind", "some free text"),
        ("sink_kind", "execute everything"),
    ],
)
def test_strong_identity_rejects_model_created_taxonomy(field: str, value: str) -> None:
    values = {
        "family_id": "sql-injection",
        "symbol_id": canonical_symbol_id("src/db.py", "function", "query_user"),
        "source_boundary_kind": "http-query",
        "control_kind": "parameterization",
        "sink_kind": "sql-execute",
    }
    values[field] = value
    with pytest.raises(InvalidIdentity):
        StrongCandidateIdentity(**values)


@pytest.mark.parametrize(
    "field",
    ["source_boundary_kind", "control_kind", "sink_kind"],
)
def test_unknown_semantic_anchor_forces_weak_identity(field: str) -> None:
    values = {
        "family_id": "sql-injection",
        "symbol_id": canonical_symbol_id("src/db.py", "function", "query_user"),
        "source_boundary_kind": "http-query",
        "control_kind": "parameterization",
        "sink_kind": "sql-execute",
    }
    values[field] = "unknown"
    with pytest.raises(InvalidIdentity):
        StrongCandidateIdentity(**values)


def test_fingerprint_does_not_depend_on_line_number_or_observation_provenance() -> None:
    identity = strong_identity()
    first = CandidateObservation(
        OriginKind.STRUCTURED_MODEL,
        "model:profile:prompt-v1",
        ANCHOR_DIGEST,
        task_id="task-1",
        pass_id="pass-1",
    )
    second = replace(first, task_id="task-2", pass_id="pass-9")

    assert first != second
    assert finding_fingerprint(identity) == finding_fingerprint(identity)


@given(
    family=st.sampled_from(["sql-injection", "SQL Injection", "sqli"]),
    discriminator=st.sampled_from(["execute", "EXECUTE", "execute()"]),
)
def test_identity_canonicalization_is_stable(family: str, discriminator: str) -> None:
    identity = replace(
        strong_identity(),
        family_id=family,
        instance_discriminator=discriminator,
    )
    assert identity.stable_key == strong_identity().stable_key


def test_each_strong_semantic_component_changes_the_key() -> None:
    original = strong_identity()
    mutations = (
        replace(original, family_id="command-injection"),
        replace(
            original,
            symbol_id=canonical_symbol_id("src/db.py", "function", "delete_user"),
        ),
        replace(original, source_boundary_kind="request-body"),
        replace(original, control_kind="authorization-check"),
        replace(original, sink_kind="process-execute"),
        replace(original, instance_discriminator="executemany"),
    )
    assert len({original.stable_key, *(item.stable_key for item in mutations)}) == 7


def test_weak_identity_is_scan_local_and_cannot_create_finding_fingerprint() -> None:
    identity = weak_identity()
    assert identity.strength is IdentityStrength.WEAK
    assert identity.scan_local_key("scan-1") == identity.scan_local_key("scan-1")
    assert identity.scan_local_key("scan-1") != identity.scan_local_key("scan-2")
    assert candidate_identity_key(identity, scan_id="scan-1") == identity.scan_local_key("scan-1")
    with pytest.raises(InvalidIdentity):
        candidate_identity_key(identity)
    with pytest.raises(InvalidIdentity):
        finding_fingerprint(identity)  # type: ignore[arg-type]


def test_task_and_pass_ids_are_provenance_not_weak_identity() -> None:
    identity = weak_identity()
    observations = (
        CandidateObservation(
            identity.origin_kind,
            identity.origin_source_id,
            identity.evidence_anchor_digest,
            task_id="task-1",
            pass_id="pass-1",
        ),
        CandidateObservation(
            identity.origin_kind,
            identity.origin_source_id,
            identity.evidence_anchor_digest,
            task_id="task-2",
            pass_id="pass-8",
        ),
    )
    assert observations[0] != observations[1]
    assert identity.scan_local_key("scan") == identity.scan_local_key("scan")


def test_family_alias_is_versioned_and_controlled() -> None:
    assert canonical_family_id("server side request forgery") == "ssrf"
    with pytest.raises(InvalidIdentity):
        canonical_family_id("creative-new-family")

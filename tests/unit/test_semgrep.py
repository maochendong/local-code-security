from __future__ import annotations

import json
import re
import stat
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from code_security.adapters.model import CancellationToken, ModelCancelled
from code_security.adapters.semgrep import (
    SemgrepExecutionError,
    SemgrepInvalidOutput,
    SemgrepMetadataError,
    SemgrepOutputTooLarge,
    SemgrepRulesMismatch,
    SemgrepRunner,
    SemgrepTimeout,
    SemgrepUnavailable,
    SemgrepVersionMismatch,
    candidate_identity_for_match,
    compute_rules_digest,
    parse_semgrep_output,
)
from code_security.domain.identity import (
    StrongCandidateIdentity,
    WeakCandidateIdentity,
    canonical_symbol_id,
)


def _security_metadata(**overrides: Any) -> dict[str, Any]:
    value: dict[str, Any] = {
        "family_id": "path-traversal",
        "cwe": ["CWE-22: Improper Limitation of a Pathname"],
        "source_boundary": "path-param",
        "control_kind": "canonicalization",
        "sink_kind": "file-read",
        "instance_kind": "read-file",
    }
    value.update(overrides)
    return value


def _result(
    *,
    path: str = "src/app.py",
    start_line: int = 2,
    security: object | None = None,
) -> dict[str, Any]:
    if security is None:
        security = _security_metadata()
    return {
        "check_id": "local.path-traversal",
        "path": path,
        "start": {"line": start_line, "col": 12, "offset": 20},
        "end": {"line": start_line, "col": 22, "offset": 30},
        "extra": {
            "message": "Untrusted path reaches open",
            "severity": "ERROR",
            "lines": "open(user_path)",
            "metadata": {"security": security},
            "metavars": {
                "$PATH": {
                    "abstract_content": "user_path",
                    "start": {"line": start_line, "col": 17, "offset": 25},
                    "end": {"line": start_line, "col": 26, "offset": 34},
                }
            },
        },
    }


def _payload(*results: dict[str, Any], errors: list[object] | None = None) -> bytes:
    return json.dumps(
        {"version": "1.99.0", "results": list(results), "errors": errors or []}
    ).encode()


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    (target / "src" / "app.py").write_text(
        "def read(user_path):\n    return open(user_path).read()\n" + ("\n" * 24),
        encoding="utf-8",
    )
    return target


def _write_fake_semgrep(tmp_path: Path, scan_body: str) -> tuple[Path, Path]:
    executable = tmp_path / "fake semgrep;not-a-shell"
    record = tmp_path / "args.json"
    executable.write_text(
        "#!" + sys.executable + "\n"
        "import json, os, pathlib, sys\n"
        "if sys.argv[1:] == ['--version']:\n"
        "    print('1.99.0')\n"
        "    raise SystemExit(0)\n"
        "pathlib.Path(os.environ['FAKE_SEMGREP_ARGS']).write_text("
        "json.dumps(sys.argv[1:]), encoding='utf-8')\n"
        + scan_body
        + "\n",
        encoding="utf-8",
    )
    executable.chmod(executable.stat().st_mode | stat.S_IXUSR)
    return executable, record


def _write_blocking_process_group_semgrep(
    tmp_path: Path,
    *,
    blocked_phase: str,
) -> tuple[Path, Path, Path]:
    executable = tmp_path / f"blocking-semgrep-{blocked_phase}"
    ready = tmp_path / f"{blocked_phase}-ready"
    heartbeat = tmp_path / f"{blocked_phase}-child-heartbeat"
    child = (
        "import pathlib,time\n"
        f"path=pathlib.Path({str(heartbeat)!r})\n"
        "while True:\n"
        "    with path.open('a', encoding='utf-8') as stream:\n"
        "        stream.write('x')\n"
        "    time.sleep(0.01)\n"
    )
    executable.write_text(
        "#!" + sys.executable + "\n"
        "import json, pathlib, subprocess, sys, time\n"
        f"blocked_phase={blocked_phase!r}\n"
        f"ready=pathlib.Path({str(ready)!r})\n"
        f"child={child!r}\n"
        "phase='version' if sys.argv[1:] == ['--version'] else 'scan'\n"
        "if phase == blocked_phase:\n"
        "    subprocess.Popen([sys.executable, '-c', child])\n"
        f"    heartbeat=pathlib.Path({str(heartbeat)!r})\n"
        "    while not heartbeat.exists():\n"
        "        time.sleep(0.005)\n"
        "    ready.write_text('ready', encoding='utf-8')\n"
        "    while True:\n"
        "        time.sleep(1)\n"
        "if phase == 'version':\n"
        "    print('1.99.0')\n"
        "else:\n"
        "    print(json.dumps({'version':'1.99.0','results':[],'errors':[]}))\n",
        encoding="utf-8",
    )
    executable.chmod(executable.stat().st_mode | stat.S_IXUSR)
    return executable, ready, heartbeat


def test_rules_digest_is_location_independent_and_content_sensitive(tmp_path: Path) -> None:
    first = tmp_path / "one" / "rules"
    second = tmp_path / "two" / "rules"
    for root in (first, second):
        root.mkdir(parents=True)
        (root / "a.yaml").write_text("rules: []\n", encoding="utf-8")
        (root / "nested").mkdir()
        (root / "nested" / "b.yaml").write_text("rules: []\n", encoding="utf-8")

    assert compute_rules_digest((first,)) == compute_rules_digest((second,))
    original = compute_rules_digest((first,))
    (first / "a.yaml").write_text("rules:\n- id: changed\n", encoding="utf-8")
    assert compute_rules_digest((first,)) != original


def test_bundled_rules_cover_frozen_high_confidence_control_mappings() -> None:
    rules = (
        Path("src/code_security/resources/semgrep/python-security.yml")
        .read_text(encoding="utf-8")
        .lower()
    )
    for rule_id in (
        "jwt-signature-verification-disabled",
        "cookie-missing-security-settings",
        "tls-verification-disabled",
        "uploaded-client-filename-write",
        "tenant-query-omits-tenant-scope",
        "client-admin-flag-authorization",
    ):
        assert rule_id in rules
    for control_id in (
        "ac-003",
        "ac-004",
        "ac-006",
        "ac-014",
        "ac-015",
        "se-006",
        "se-004",
        "tr-006",
        "fs-005",
        "fs-006",
        "fs-008",
    ):
        assert control_id in rules
    assert '$form.get("admin")' in rules
    assert "current_tenant_id" in rules
    cookie_rule = rules.split(
        "- id: code-security.python.cookie-missing-security-settings", 1
    )[1].split("- id: code-security.python.tls-verification-disabled", 1)[0]
    assert "pattern-either:" in cookie_rule
    assert cookie_rule.count("- patterns:") == 3
    assert cookie_rule.count("pattern-not:") == 3


def test_bundled_rule_control_ids_are_known_automatic_catalog_controls() -> None:
    from code_security.application.control_catalog import load_bundled_control_catalog
    from code_security.contracts.resources import ResourceRegistry
    from code_security.domain.controls import ControlAssessmentMode

    rules = Path("src/code_security/resources/semgrep/python-security.yml").read_text(
        encoding="utf-8"
    )
    catalog = load_bundled_control_catalog(ResourceRegistry())
    mapped = {
        control_id
        for line in re.findall(r"control_ids:\s*\[([^]]+)\]", rules)
        for control_id in re.findall(r'"([A-Z]+-[0-9]{3})"', line)
    }
    assert mapped
    assert mapped <= set(catalog.by_id)
    assert all(
        catalog.by_id[control_id].assessment_mode
        is not ControlAssessmentMode.MANUAL_EVIDENCE
        for control_id in mapped
    )


def test_parser_normalizes_security_metadata_and_preserves_provenance(tmp_path: Path) -> None:
    target = _target(tmp_path)
    matches = parse_semgrep_output(
        _payload(_result()),
        target_root=target,
        analyzer_version="1.99.0",
        rules_digest="a" * 64,
    )

    assert len(matches) == 1
    match = matches[0]
    assert match.analyzer_id == "semgrep"
    assert match.analyzer_version == "1.99.0"
    assert match.rule_id == "local.path-traversal"
    assert match.path == "src/app.py"
    assert match.start.line == 2
    assert match.end.column == 22
    assert match.security.family_id == "path-traversal"
    assert match.security.cwe == ("CWE-22",)
    assert match.security.source_boundary_kind == "path-param"
    assert match.security.control_kind == "canonicalization"
    assert match.security.sink_kind == "file-read"
    assert match.security.instance_discriminator == "read-file"
    assert match.security.control_ids == ()
    assert match.metavariables[0].name == "$PATH"
    assert match.metavariables[0].abstract_content == "user_path"
    assert len(match.matched_code_digest) == 64
    assert len(match.syntax_anchor_digest) == 64
    assert len(match.result_digest) == 64


def test_parser_accepts_frozen_control_ids_and_rejects_unknown_ids(tmp_path: Path) -> None:
    target = _target(tmp_path)
    match = parse_semgrep_output(
        _payload(_result(security=_security_metadata(control_ids=["FS-008"]))),
        target_root=target,
        analyzer_version="1.99.0",
        rules_digest="a" * 64,
    )[0]
    assert match.security.control_ids == ("FS-008",)

    with pytest.raises(SemgrepMetadataError, match="control_ids"):
        parse_semgrep_output(
            _payload(_result(security=_security_metadata(control_ids=["AC-999"]))),
            target_root=target,
            analyzer_version="1.99.0",
            rules_digest="a" * 64,
        )


def test_syntax_anchor_does_not_depend_on_line_number(tmp_path: Path) -> None:
    target = _target(tmp_path)
    first = parse_semgrep_output(
        _payload(_result(start_line=2)),
        target_root=target,
        analyzer_version="1.99.0",
        rules_digest="a" * 64,
    )[0]
    second = parse_semgrep_output(
        _payload(_result(start_line=20)),
        target_root=target,
        analyzer_version="1.99.0",
        rules_digest="a" * 64,
    )[0]
    assert first.syntax_anchor_digest == second.syntax_anchor_digest
    assert first.result_digest != second.result_digest


def test_complete_metadata_and_symbol_create_strong_identity(tmp_path: Path) -> None:
    match = parse_semgrep_output(
        _payload(_result()),
        target_root=_target(tmp_path),
        analyzer_version="1.99.0",
        rules_digest="a" * 64,
    )[0]
    symbol_id = canonical_symbol_id("src/app.py", "function", "read")
    identity = candidate_identity_for_match(match, symbol_id=symbol_id)
    assert isinstance(identity, StrongCandidateIdentity)
    assert identity.family_id == "path-traversal"
    assert identity.instance_discriminator == "read-file"


@pytest.mark.parametrize(
    "security",
    [
        {"family_id": "path-traversal", "cwe": []},
        _security_metadata(source_boundary=None),
        _security_metadata(control_kind="unknown"),
    ],
)
def test_missing_identity_inputs_create_weak_identity(
    tmp_path: Path, security: dict[str, Any]
) -> None:
    match = parse_semgrep_output(
        _payload(_result(security=security)),
        target_root=_target(tmp_path),
        analyzer_version="1.99.0",
        rules_digest="a" * 64,
    )[0]
    identity = candidate_identity_for_match(match)
    assert isinstance(identity, WeakCandidateIdentity)
    assert identity.origin_source_id == "semgrep:local.path-traversal"
    assert identity.normalized_path == "src/app.py"
    assert identity.evidence_anchor_digest == match.syntax_anchor_digest


@pytest.mark.parametrize(
    ("security", "pattern"),
    [
        ({"cwe": []}, "family_id"),
        ({"family_id": "path-traversal"}, "cwe"),
        (_security_metadata(cwe="CWE-22"), "array"),
        (_security_metadata(typo_control="canonicalization"), "unknown"),
        (_security_metadata(control_ids=["FS-008", "FS-008"]), "control_ids"),
        (_security_metadata(source_boundary="invented-boundary"), "taxonomy"),
    ],
)
def test_invalid_security_metadata_is_explicit(
    tmp_path: Path, security: dict[str, Any], pattern: str
) -> None:
    with pytest.raises(SemgrepMetadataError, match=pattern):
        parse_semgrep_output(
            _payload(_result(security=security)),
            target_root=_target(tmp_path),
            analyzer_version="1.99.0",
            rules_digest="a" * 64,
        )


@pytest.mark.parametrize("path", ["../secret.py", "/outside/secret.py", "a\\b.py"])
def test_parser_rejects_unsafe_result_paths(tmp_path: Path, path: str) -> None:
    with pytest.raises(SemgrepInvalidOutput, match="path"):
        parse_semgrep_output(
            _payload(_result(path=path)),
            target_root=_target(tmp_path),
            analyzer_version="1.99.0",
            rules_digest="a" * 64,
        )


def test_parser_rejects_location_outside_target_file(tmp_path: Path) -> None:
    with pytest.raises(SemgrepInvalidOutput, match="outside the target file"):
        parse_semgrep_output(
            _payload(_result(start_line=999)),
            target_root=_target(tmp_path),
            analyzer_version="1.99.0",
            rules_digest="a" * 64,
        )


def test_semgrep_reported_errors_are_not_zero_candidates(tmp_path: Path) -> None:
    with pytest.raises(SemgrepExecutionError, match="reported errors"):
        parse_semgrep_output(
            _payload(errors=[{"type": "ParseError", "message": "source omitted"}]),
            target_root=_target(tmp_path),
            analyzer_version="1.99.0",
            rules_digest="a" * 64,
        )


def test_runner_uses_frozen_argument_array_and_records_version_and_rules_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _target(tmp_path / "target with spaces")
    rule = tmp_path / "rules with spaces" / "security.yaml"
    rule.parent.mkdir()
    rule.write_text("rules: []\n", encoding="utf-8")
    digest = compute_rules_digest((rule,))
    payload = _payload(_result()).decode()
    executable, record = _write_fake_semgrep(
        tmp_path,
        "print(" + repr(payload) + ")",
    )
    monkeypatch.setenv("FAKE_SEMGREP_ARGS", str(record))

    runner = SemgrepRunner(
        executable=executable,
        rules=(rule,),
        expected_version="1.99.0",
        expected_rules_digest=digest,
    )
    result = runner.run(target)

    assert result.version == "1.99.0"
    assert result.rules_digest == digest
    assert len(result.matches) == 1
    assert json.loads(record.read_text(encoding="utf-8")) == [
        "scan",
        "--json",
        "--quiet",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--no-rewrite-rule-ids",
        "--config",
        str(rule.resolve()),
        ".",
    ]
    assert not (tmp_path / "not-a-shell").exists()


def test_runner_missing_executable_is_explicit(tmp_path: Path) -> None:
    rule = tmp_path / "rule.yaml"
    rule.write_text("rules: []\n", encoding="utf-8")
    runner = SemgrepRunner(
        executable=tmp_path / "missing-semgrep",
        rules=(rule,),
        expected_version="1.99.0",
        expected_rules_digest=compute_rules_digest((rule,)),
    )
    with pytest.raises(SemgrepUnavailable):
        runner.run(_target(tmp_path / "repo"))


def test_runner_version_mismatch_is_explicit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    executable, record = _write_fake_semgrep(tmp_path, "print('{}')")
    monkeypatch.setenv("FAKE_SEMGREP_ARGS", str(record))
    rule = tmp_path / "rule.yaml"
    rule.write_text("rules: []\n", encoding="utf-8")
    runner = SemgrepRunner(
        executable=executable,
        rules=(rule,),
        expected_version="2.0.0",
        expected_rules_digest=compute_rules_digest((rule,)),
    )
    with pytest.raises(SemgrepVersionMismatch, match="expected"):
        runner.run(_target(tmp_path / "repo"))


def test_runner_rechecks_rules_digest_before_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    executable, record = _write_fake_semgrep(tmp_path, "print('{}')")
    monkeypatch.setenv("FAKE_SEMGREP_ARGS", str(record))
    rule = tmp_path / "rule.yaml"
    rule.write_text("rules: []\n", encoding="utf-8")
    digest = compute_rules_digest((rule,))
    runner = SemgrepRunner(
        executable=executable,
        rules=(rule,),
        expected_version="1.99.0",
        expected_rules_digest=digest,
    )
    rule.write_text("rules:\n- id: mutated\n", encoding="utf-8")
    with pytest.raises(SemgrepRulesMismatch):
        runner.run(_target(tmp_path / "repo"))


def test_runner_rechecks_rules_digest_after_execution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rule = tmp_path / "rule.yaml"
    rule.write_text("rules: []\n", encoding="utf-8")
    digest = compute_rules_digest((rule,))
    payload = _payload(_result()).decode()
    scan_body = (
        "pathlib.Path(os.environ['FAKE_SEMGREP_RULE']).write_text("
        "'rules:\\n- id: changed\\n', encoding='utf-8'); "
        "print(" + repr(payload) + ")"
    )
    executable, record = _write_fake_semgrep(tmp_path, scan_body)
    monkeypatch.setenv("FAKE_SEMGREP_ARGS", str(record))
    monkeypatch.setenv("FAKE_SEMGREP_RULE", str(rule))
    runner = SemgrepRunner(
        executable=executable,
        rules=(rule,),
        expected_version="1.99.0",
        expected_rules_digest=digest,
    )
    with pytest.raises(SemgrepRulesMismatch, match="during execution"):
        runner.run(_target(tmp_path / "repo"))


@pytest.mark.parametrize(
    ("scan_body", "error_type", "timeout_seconds"),
    [
        ("import time; time.sleep(5)", SemgrepTimeout, 0.1),
        ("print('x' * 100000)", SemgrepOutputTooLarge, 2.0),
        ("print('not-json')", SemgrepInvalidOutput, 2.0),
        (
            "print('failure', file=sys.stderr); raise SystemExit(2)",
            SemgrepExecutionError,
            2.0,
        ),
    ],
)
def test_runner_failures_are_explicit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    scan_body: str,
    error_type: type[Exception],
    timeout_seconds: float,
) -> None:
    executable, record = _write_fake_semgrep(tmp_path, scan_body)
    monkeypatch.setenv("FAKE_SEMGREP_ARGS", str(record))
    rule = tmp_path / "rule.yaml"
    rule.write_text("rules: []\n", encoding="utf-8")
    runner = SemgrepRunner(
        executable=executable,
        rules=(rule,),
        expected_version="1.99.0",
        expected_rules_digest=compute_rules_digest((rule,)),
        timeout_seconds=timeout_seconds,
        max_output_bytes=1024,
    )
    with pytest.raises(error_type):
        runner.run(_target(tmp_path / "repo"))


def test_rules_digest_rejects_symlinks(tmp_path: Path) -> None:
    rule = tmp_path / "rule.yaml"
    rule.write_text("rules: []\n", encoding="utf-8")
    link = tmp_path / "linked-rule.yaml"
    link.symlink_to(rule)
    with pytest.raises(SemgrepRulesMismatch, match="symbolic link"):
        compute_rules_digest((link,))


@pytest.mark.parametrize("blocked_phase", ("version", "scan"))
def test_runner_cancellation_kills_the_entire_process_group(
    tmp_path: Path,
    blocked_phase: str,
) -> None:
    executable, ready, heartbeat = _write_blocking_process_group_semgrep(
        tmp_path,
        blocked_phase=blocked_phase,
    )
    rule = tmp_path / "rule.yaml"
    rule.write_text("rules: []\n", encoding="utf-8")
    runner = SemgrepRunner(
        executable=executable,
        rules=(rule,),
        expected_version="1.99.0",
        expected_rules_digest=compute_rules_digest((rule,)),
        timeout_seconds=30,
    )
    cancellation = CancellationToken()
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(
            runner.run,
            _target(tmp_path / "repo"),
            cancellation,
        )
        deadline = time.monotonic() + 2
        while not ready.exists() and not future.done() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert ready.exists(), "fake Semgrep did not enter its blocking phase"
        cancellation.cancel("user_cancelled")
        with pytest.raises(ModelCancelled, match="user_cancelled"):
            future.result(timeout=2)

    deadline = time.monotonic() + 1
    while not heartbeat.exists() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert heartbeat.exists(), "child process never emitted a heartbeat"
    settled_size = heartbeat.stat().st_size
    time.sleep(0.15)
    assert heartbeat.stat().st_size == settled_size

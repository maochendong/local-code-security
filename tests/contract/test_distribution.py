from __future__ import annotations

import configparser
import re
import shutil
import subprocess
import tarfile
import zipfile
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from pathlib import Path, PurePosixPath

import pytest

pytestmark = pytest.mark.integration

PROJECT_ROOT = Path(__file__).resolve().parents[2]
EXPECTED_RESOURCE_MEMBERS = frozenset(
    {
        "code_security/resources/controls/security-controls-v1.json",
        "code_security/resources/evaluation/control-qualification-suite-v1.json",
        "code_security/resources/policies/agent_system.md",
        "code_security/resources/prompts/attack_path.md",
        "code_security/resources/prompts/control_assessment.md",
        "code_security/resources/prompts/discovery.md",
        "code_security/resources/prompts/system.md",
        "code_security/resources/prompts/threat_model.md",
        "code_security/resources/prompts/validation.md",
        "code_security/resources/schemas/attack-path-set-v1.schema.json",
        "code_security/resources/schemas/candidate-set-v1.schema.json",
        "code_security/resources/schemas/control-coverage-v1.schema.json",
        "code_security/resources/schemas/control-observation-set-v1.schema.json",
        "code_security/resources/schemas/coverage-v1.schema.json",
        "code_security/resources/schemas/eval-manifest-v1.schema.json",
        "code_security/resources/schemas/eval-manifest-v2.schema.json",
        "code_security/resources/schemas/findings-v1.schema.json",
        "code_security/resources/schemas/scan-manifest-v1.schema.json",
        "code_security/resources/schemas/threat-model-v1.schema.json",
        "code_security/resources/schemas/validation-set-v1.schema.json",
        "code_security/resources/semgrep/python-security.yml",
        "code_security/resources/taxonomy/v1.json",
    }
)


@dataclass(frozen=True, slots=True)
class BuiltDistribution:
    wheel: Path
    sdist: Path
    build_log: str


@pytest.fixture(scope="module")
def built_distribution(tmp_path_factory: pytest.TempPathFactory) -> BuiltDistribution:
    output = tmp_path_factory.mktemp("distribution")
    completed = subprocess.run(
        ["uv", "build", "--out-dir", str(output)],
        cwd=PROJECT_ROOT,
        text=True,
        capture_output=True,
        timeout=120,
        check=False,
    )
    build_log = completed.stdout + completed.stderr
    assert completed.returncode == 0, build_log
    wheels = tuple(output.glob("*.whl"))
    sdists = tuple(output.glob("*.tar.gz"))
    assert len(wheels) == 1, build_log
    assert len(sdists) == 1, build_log
    return BuiltDistribution(wheels[0], sdists[0], build_log)


def _wheel_members(path: Path) -> set[str]:
    with zipfile.ZipFile(path) as archive:
        return set(archive.namelist())


def _wheel_member(path: Path, suffix: str) -> bytes:
    with zipfile.ZipFile(path) as archive:
        matches = [name for name in archive.namelist() if name.endswith(suffix)]
        assert len(matches) == 1
        return archive.read(matches[0])


def _sdist_members(path: Path) -> set[str]:
    with tarfile.open(path, "r:gz") as archive:
        members = set()
        for item in archive.getnames():
            _root, separator, relative = item.partition("/")
            if separator and relative:
                members.add(relative)
        return members


def _sdist_member(path: Path, suffix: str) -> bytes:
    with tarfile.open(path, "r:gz") as archive:
        matches = [item for item in archive.getmembers() if item.name.endswith(suffix)]
        assert len(matches) == 1
        extracted = archive.extractfile(matches[0])
        assert extracted is not None
        return extracted.read()


def _is_forbidden_release_member(member: str) -> bool:
    """Reject runtime captures without excluding the bundled prompt cards."""

    path = PurePosixPath(member)
    parts = tuple(part.lower() for part in path.parts)
    stem_tokens = tuple(token for token in re.split(r"[^a-z0-9]+", path.stem.lower()) if token)
    stem_words = set(stem_tokens)
    compact_stem = "".join(stem_tokens)
    suffix = path.suffix.lower()

    if "cache" in parts or "cache" in stem_words:
        return True
    if {"model", "response"} <= stem_words:
        return True
    if {"captured", "prompt"} <= stem_words or {"runtime", "prompt"} <= stem_words:
        return True
    if "transcript" in stem_words or "capture" in stem_words:
        return True
    return suffix in {".jpg", ".jpeg", ".png"} and "screenshot" in compact_stem


def _expected_package_members() -> set[str]:
    package_root = PROJECT_ROOT / "src" / "code_security"
    source_modules = {
        path.relative_to(PROJECT_ROOT / "src").as_posix()
        for path in package_root.rglob("*.py")
        if path.is_file()
    }
    return source_modules | set(EXPECTED_RESOURCE_MEMBERS)


@pytest.mark.parametrize(
    "member",
    (
        "code_security/runtime/model_response.json",
        "code_security/runtime/captured_prompt.md",
        "code_security/runtime/runtime-cache.json",
        "code_security/generic-cache.json",
        "code_security/runtime/screenshot.png",
        "code_security/runtime/session-screenshot.jpg",
        "code_security/runtime/session_screenshot.jpeg",
    ),
)
def test_release_contract_rejects_runtime_capture_and_screenshot_names(member: str) -> None:
    assert _is_forbidden_release_member(member)


def test_release_contract_allows_bundled_static_prompt_resources() -> None:
    assert not _is_forbidden_release_member("code_security/resources/prompts/control_assessment.md")


def test_built_archives_contain_every_runtime_module_and_resource(
    built_distribution: BuiltDistribution,
) -> None:
    wheel = _wheel_members(built_distribution.wheel)
    sdist = _sdist_members(built_distribution.sdist)
    expected_package = _expected_package_members()
    wheel_package = {name for name in wheel if name.startswith("code_security/")}
    sdist_package = {
        name.removeprefix("src/") for name in sdist if name.startswith("src/code_security/")
    }
    assert wheel_package == expected_package
    assert sdist_package == expected_package

    required_modules = {
        "code_security/mcp/__init__.py",
        "code_security/mcp/contracts.py",
        "code_security/mcp/runtime.py",
        "code_security/mcp/server.py",
        "code_security/mcp/tools.py",
        "code_security/domain/deep.py",
        "code_security/evaluation/qualification_receipt.py",
    }
    required_resources = set(EXPECTED_RESOURCE_MEMBERS)

    assert required_modules | required_resources <= wheel
    assert {f"src/{path}" for path in required_modules | required_resources} <= sdist
    assert any(path.startswith("code_security/resources/schemas/") for path in wheel)
    assert any(path.startswith("code_security/resources/prompts/") for path in wheel)
    assert "code_security/resources/taxonomy/v1.json" in wheel
    assert "code_security/resources/semgrep/python-security.yml" in wheel
    control_resources = {
        "code_security/resources/controls/security-controls-v1.json",
        "code_security/resources/prompts/control_assessment.md",
        "code_security/resources/schemas/control-observation-set-v1.schema.json",
        "code_security/resources/schemas/control-coverage-v1.schema.json",
    }
    assert control_resources <= wheel
    assert {f"src/{path}" for path in control_resources} <= sdist


def test_wheel_metadata_freezes_dependency_and_console_script_contracts(
    built_distribution: BuiltDistribution,
) -> None:
    metadata = BytesParser(policy=policy.default).parsebytes(
        _wheel_member(built_distribution.wheel, ".dist-info/METADATA")
    )
    entry_points = configparser.ConfigParser(interpolation=None)
    entry_points.read_string(
        _wheel_member(built_distribution.wheel, ".dist-info/entry_points.txt").decode("utf-8")
    )

    assert "mcp<2.2,>=2.1.1" in metadata.get_all("Requires-Dist", [])
    assert dict(entry_points["console_scripts"]) == {
        "code-security": "code_security.cli:main",
        "code-security-agent-jsonl": "code_security.agent_jsonl.cli:main",
        "code-security-eval": "code_security.evaluation.cli:main",
    }


@pytest.mark.parametrize("archive_kind", ["wheel", "sdist"])
def test_release_archives_exclude_test_state_cache_and_secret_files(
    built_distribution: BuiltDistribution,
    archive_kind: str,
) -> None:
    members = (
        _wheel_members(built_distribution.wheel)
        if archive_kind == "wheel"
        else _sdist_members(built_distribution.sdist)
    )

    for name in members:
        path = PurePosixPath(name)
        lowered_parts = tuple(part.lower() for part in path.parts)
        lowered_name = path.name.lower()
        assert "tests" not in lowered_parts
        assert "fixtures" not in lowered_parts
        assert "__pycache__" not in lowered_parts
        assert not lowered_name.endswith((".pyc", ".sqlite", ".sqlite3", ".db"))
        assert not lowered_name.endswith((".sqlite-wal", ".sqlite-shm", ".db-wal", ".db-shm"))
        assert lowered_name not in {".env", "id_rsa", "id_ed25519", "credentials.json"}
        assert not lowered_name.endswith((".pem", ".key", ".p12"))
        assert "secret" not in lowered_name
        assert not _is_forbidden_release_member(name)


def test_distribution_metadata_passes_twine_or_equivalent_offline_checks(
    built_distribution: BuiltDistribution,
) -> None:
    assert "Successfully built" in built_distribution.build_log
    twine = shutil.which("twine")
    if twine is not None:
        completed = subprocess.run(
            [twine, "check", str(built_distribution.wheel), str(built_distribution.sdist)],
            cwd=PROJECT_ROOT,
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        assert completed.returncode == 0, completed.stdout + completed.stderr
        return

    wheel_metadata = BytesParser(policy=policy.default).parsebytes(
        _wheel_member(built_distribution.wheel, ".dist-info/METADATA")
    )
    sdist_metadata = BytesParser(policy=policy.default).parsebytes(
        _sdist_member(built_distribution.sdist, "/PKG-INFO")
    )
    for metadata in (wheel_metadata, sdist_metadata):
        assert metadata["Name"] == "local-code-security"
        assert metadata["Version"] == "0.1.0"
        assert metadata["Summary"]
        assert metadata["Description-Content-Type"] == "text/markdown"
        assert metadata.get_payload().strip()

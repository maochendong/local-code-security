from __future__ import annotations

import json
import os
import site
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

pytestmark = pytest.mark.e2e

PROJECT_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True, slots=True)
class InstalledDistribution:
    root: Path
    bin_dir: Path
    environment: dict[str, str]

    def script(self, name: str) -> Path:
        candidates = (self.bin_dir / name, self.bin_dir / f"{name}.exe")
        matches = tuple(path for path in candidates if path.is_file())
        assert len(matches) == 1
        return matches[0]


@pytest.fixture(scope="module")
def installed_distribution(tmp_path_factory: pytest.TempPathFactory) -> InstalledDistribution:
    root = tmp_path_factory.mktemp("installed-distribution")
    distribution = root / "dist"
    build = subprocess.run(
        ["uv", "build", "--out-dir", str(distribution)],
        cwd=PROJECT_ROOT,
        text=True,
        capture_output=True,
        timeout=120,
        check=False,
    )
    assert build.returncode == 0, build.stdout + build.stderr
    wheels = tuple(distribution.glob("*.whl"))
    assert len(wheels) == 1

    environment_root = root / "venv"
    create = subprocess.run(
        [sys.executable, "-m", "venv", str(environment_root)],
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert create.returncode == 0, create.stdout + create.stderr
    bin_dir = environment_root / ("Scripts" if os.name == "nt" else "bin")
    python = bin_dir / ("python.exe" if os.name == "nt" else "python")
    install = subprocess.run(
        [
            str(python),
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-deps",
            str(wheels[0]),
        ],
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert install.returncode == 0, install.stdout + install.stderr

    environment = {
        key: value for key, value in os.environ.items() if not key.startswith("CODE_SECURITY_")
    }
    environment["PYTHONNOUSERSITE"] = "1"
    environment["PYTHONPATH"] = os.pathsep.join(site.getsitepackages())
    imported = subprocess.run(
        [
            str(python),
            "-c",
            "import code_security; print(code_security.__file__)",
        ],
        cwd=root,
        env=environment,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert imported.returncode == 0, imported.stdout + imported.stderr
    assert Path(imported.stdout.strip()).is_relative_to(environment_root)
    return InstalledDistribution(environment_root, bin_dir, environment)


@pytest.mark.parametrize(
    ("script_name", "usage"),
    [
        ("code-security", "usage: code-security"),
        ("code-security-eval", "usage: code-security-eval"),
        ("code-security-agent-jsonl", "usage: code-security-agent-jsonl"),
    ],
)
def test_installed_console_scripts_expose_help(
    installed_distribution: InstalledDistribution,
    tmp_path: Path,
    script_name: str,
    usage: str,
) -> None:
    completed = subprocess.run(
        [str(installed_distribution.script(script_name)), "--help"],
        cwd=tmp_path,
        env=installed_distribution.environment,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert usage in completed.stdout


def test_wheel_only_install_can_read_all_control_resources(
    installed_distribution: InstalledDistribution,
    tmp_path: Path,
) -> None:
    completed = subprocess.run(
        [
            str(installed_distribution.script("code-security")),
            "--help",
        ],
        cwd=tmp_path,
        env=installed_distribution.environment,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    installed_resources = installed_distribution.root / "lib"
    if os.name == "nt":
        installed_resources = installed_distribution.root / "Lib"
    resource_root = next(installed_resources.glob("python*/site-packages/code_security/resources"))
    assert {
        path.relative_to(resource_root).as_posix()
        for path in resource_root.rglob("*")
        if path.is_file()
    } >= {
        "controls/security-controls-v1.json",
        "prompts/control_assessment.md",
        "schemas/control-observation-set-v1.schema.json",
        "schemas/control-coverage-v1.schema.json",
    }


def test_installed_mcp_entrypoint_fails_closed_without_repository_allowlist(
    installed_distribution: InstalledDistribution,
    tmp_path: Path,
) -> None:
    environment = dict(installed_distribution.environment)
    environment["CODE_SECURITY_STATE_DIR"] = str(tmp_path / "state")
    completed = subprocess.run(
        [str(installed_distribution.script("code-security")), "mcp"],
        cwd=tmp_path,
        env=environment,
        stdin=subprocess.DEVNULL,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )

    assert completed.returncode == 2
    assert completed.stdout == ""
    error = json.loads(completed.stderr)
    assert error["error"]["code"] == "ConfigError"
    assert "allowed_repository_roots" in error["error"]["message"]

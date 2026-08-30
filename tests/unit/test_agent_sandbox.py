from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from code_security.adapters import agent_sandbox
from code_security.adapters.agent_sandbox import (
    AgentSandboxError,
    AgentSandboxUnavailable,
    LinuxBwrapSandbox,
    MacOSSeatbeltSandbox,
    SandboxSpec,
    UnsandboxedAgent,
    minimal_env,
    select_sandbox,
)


def _spec(tmp_path: Path, endpoint: tuple[str, int] | None = None) -> SandboxSpec:
    snapshot = tmp_path / "snapshot"
    work = tmp_path / "agent-work"
    state = tmp_path / "state"
    for directory in (snapshot, work, state):
        directory.mkdir(exist_ok=True)
    return SandboxSpec(
        snapshot_root=snapshot,
        agent_work=work,
        state_dir=state,
        model_endpoint=endpoint,
    )


def _authorizing_spec(tmp_path: Path) -> SandboxSpec:
    base = _spec(tmp_path, endpoint=("127.0.0.1", 8000))
    authority = tmp_path / "qualification-authority"
    gold = tmp_path / "installed-package" / "control-gold"
    fixtures = tmp_path / "installed-package" / "control-fixtures"
    for directory in (authority, gold, fixtures):
        directory.mkdir(parents=True)
    private_key = authority / "private.key"
    gold_file = gold / "fixture.json"
    private_key.write_bytes(b"encrypted")
    gold_file.write_text("{}", encoding="utf-8")
    return SandboxSpec(
        snapshot_root=base.snapshot_root,
        agent_work=base.agent_work,
        state_dir=base.state_dir,
        model_endpoint=base.model_endpoint,
        denied_read_files=(private_key, gold_file),
        denied_list_directories=(authority, gold, fixtures),
        require_parent_process_denial=True,
        authorizing_evaluation=True,
    )


def test_error_codes() -> None:
    assert AgentSandboxError.code == "AGENT_SANDBOX_ERROR"
    assert AgentSandboxUnavailable.code == "AGENT_SANDBOX_UNAVAILABLE"
    assert issubclass(AgentSandboxUnavailable, AgentSandboxError)
    assert issubclass(AgentSandboxError, RuntimeError)


def test_sandbox_spec_is_frozen(tmp_path: Path) -> None:
    spec = _spec(tmp_path)
    with pytest.raises(AttributeError):
        spec.state_dir = tmp_path  # type: ignore[misc]


class TestSeatbeltProfile:
    def test_authorizing_profile_forbids_descendants_and_remote_endpoints(
        self,
        tmp_path: Path,
    ) -> None:
        sandbox = MacOSSeatbeltSandbox()
        profile = sandbox.render_profile(_authorizing_spec(tmp_path))

        assert "(deny process-fork)" in profile
        assert "(allow process-fork)" not in profile
        (tmp_path / "remote").mkdir()
        remote = _authorizing_spec(tmp_path / "remote")
        remote = SandboxSpec(
            snapshot_root=remote.snapshot_root,
            agent_work=remote.agent_work,
            state_dir=remote.state_dir,
            model_endpoint=("203.0.113.10", 443),
            denied_read_files=remote.denied_read_files,
            denied_list_directories=remote.denied_list_directories,
            require_parent_process_denial=True,
            authorizing_evaluation=True,
        )
        with pytest.raises(AgentSandboxError, match="literal loopback"):
            sandbox.render_profile(remote)

    def test_authorizing_profile_explicitly_denies_keys_gold_fixtures_and_process_info(
        self,
        tmp_path: Path,
    ) -> None:
        spec = _authorizing_spec(tmp_path)
        sandbox = MacOSSeatbeltSandbox()

        profile = sandbox.render_profile(spec)

        for path in (*spec.denied_read_files, *spec.denied_list_directories):
            assert str(path.resolve()) in profile
        assert "(deny file-read*" in profile
        assert "(deny process-info*)" in profile
        assert "(deny sysctl-read)" in profile
        assert sandbox.is_authorizing(spec) is True

    def test_probe_that_does_not_report_each_check_is_never_authorizing(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(os.path, "isfile", lambda _path: True)
        monkeypatch.setattr(os, "access", lambda _path, _mode: True)
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *_args, **_kwargs: subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout=b'{"schemaVersion":"sandbox-probe-evidence-v1","passed":[],"failures":[]}\n',
                stderr=b"",
            ),
        )

        with pytest.raises(AgentSandboxUnavailable, match="every required check"):
            MacOSSeatbeltSandbox().probe(_authorizing_spec(tmp_path))

    def test_deny_default_and_process_subset(self, tmp_path: Path) -> None:
        profile = MacOSSeatbeltSandbox().render_profile(_spec(tmp_path))
        assert "(version 1)" in profile
        assert "(deny default)" in profile
        assert "(allow process-exec)" in profile
        assert "(allow process-fork)" in profile
        assert "(allow signal (target self))" in profile
        assert "(allow file-read-metadata)" in profile

    def test_snapshot_and_system_reads_allowed(self, tmp_path: Path) -> None:
        spec = _spec(tmp_path)
        profile = MacOSSeatbeltSandbox().render_profile(spec)
        snapshot = str(spec.snapshot_root.resolve())
        assert f'(subpath "{snapshot}")' in profile
        for system_path in ("/System", "/usr", "/Library", "/bin", "/sbin", "/private/etc"):
            assert f'(subpath "{system_path}")' in profile

    def test_state_dir_unreachable_via_deny_default(self, tmp_path: Path) -> None:
        spec = _spec(tmp_path)
        profile = MacOSSeatbeltSandbox().render_profile(spec)
        state = str(spec.state_dir.resolve())
        # No allow rule may reference state_dir; deny-default keeps it unreachable
        # even when the writable agent_work tree is nested inside it.
        assert f'(subpath "{state}")' not in profile
        assert "(deny" not in profile.replace("(deny default)", "")

    def test_state_dir_under_allowed_prefix_is_refused(self, tmp_path: Path) -> None:
        spec = _spec(tmp_path)
        nested_state = spec.snapshot_root / "state"
        nested_state.mkdir()
        spec = SandboxSpec(
            snapshot_root=spec.snapshot_root,
            agent_work=spec.agent_work,
            state_dir=nested_state,
            model_endpoint=None,
        )
        with pytest.raises(AgentSandboxError, match="readable through allowed prefix"):
            MacOSSeatbeltSandbox().render_profile(spec)

    def test_agent_work_inside_snapshot_is_refused(self, tmp_path: Path) -> None:
        spec = _spec(tmp_path)
        nested_work = spec.snapshot_root / "agent-work"
        nested_work.mkdir()
        spec = SandboxSpec(
            snapshot_root=spec.snapshot_root,
            agent_work=nested_work,
            state_dir=spec.state_dir,
            model_endpoint=None,
        )
        with pytest.raises(AgentSandboxError, match="read-only snapshot"):
            MacOSSeatbeltSandbox().render_profile(spec)

    def test_agent_work_nested_in_state_dir_is_allowed(self, tmp_path: Path) -> None:
        spec = _spec(tmp_path)
        nested_work = spec.state_dir / "scans" / "scan_1" / "tasks" / "task_1" / "agent-work"
        nested_work.mkdir(parents=True)
        spec = SandboxSpec(
            snapshot_root=spec.snapshot_root,
            agent_work=nested_work,
            state_dir=spec.state_dir,
            model_endpoint=None,
        )
        profile = MacOSSeatbeltSandbox().render_profile(spec)
        assert f'(subpath "{nested_work.resolve()}")' in profile

    def test_only_agent_work_and_dev_null_writable(self, tmp_path: Path) -> None:
        spec = _spec(tmp_path)
        profile = MacOSSeatbeltSandbox().render_profile(spec)
        work = str(spec.agent_work.resolve())
        assert f"(allow file-write*\n  (subpath \"{work}\")\n  (literal \"/dev/null\"))" in profile
        assert profile.count("allow file-write*") == 1

    def test_extra_readonly_paths_included(self, tmp_path: Path) -> None:
        spec = _spec(tmp_path)
        extra = tmp_path / "python-env"
        extra.mkdir()
        spec = SandboxSpec(
            snapshot_root=spec.snapshot_root,
            agent_work=spec.agent_work,
            state_dir=spec.state_dir,
            model_endpoint=None,
            extra_readonly=(extra,),
        )
        profile = MacOSSeatbeltSandbox().render_profile(spec)
        assert f'(subpath "{extra.resolve()}")' in profile

    def test_no_endpoint_disables_network_entirely(self, tmp_path: Path) -> None:
        profile = MacOSSeatbeltSandbox().render_profile(_spec(tmp_path))
        assert "network" not in profile

    def test_loopback_endpoint_scoped_to_localhost_port(self, tmp_path: Path) -> None:
        spec = _spec(tmp_path, endpoint=("127.0.0.1", 8443))
        profile = MacOSSeatbeltSandbox().render_profile(spec)
        assert '(allow network-outbound (remote tcp "localhost:8443"))' in profile

    def test_remote_endpoint_widens_to_port_scope(self, tmp_path: Path) -> None:
        # This macOS generation only accepts localhost or * as the rule host.
        spec = _spec(tmp_path, endpoint=("203.0.113.10", 443))
        profile = MacOSSeatbeltSandbox().render_profile(spec)
        assert '(allow network-outbound (remote tcp "*:443"))' in profile

    def test_invalid_endpoint_port_rejected(self, tmp_path: Path) -> None:
        spec = _spec(tmp_path, endpoint=("127.0.0.1", 0))
        with pytest.raises(AgentSandboxError, match="invalid model endpoint"):
            MacOSSeatbeltSandbox().render_profile(spec)

    def test_wrap_argv_shape(self, tmp_path: Path) -> None:
        spec = _spec(tmp_path)
        sandbox = MacOSSeatbeltSandbox()
        wrapped = sandbox.wrap_argv(["/usr/bin/python3", "agent.py"], spec)
        assert wrapped[0] == "/usr/bin/sandbox-exec"
        assert wrapped[1] == "-p"
        assert wrapped[2] == sandbox.render_profile(spec)
        assert wrapped[3:] == ["/usr/bin/python3", "agent.py"]

    def test_wrap_argv_rejects_invalid_arguments(self, tmp_path: Path) -> None:
        sandbox = MacOSSeatbeltSandbox()
        with pytest.raises(AgentSandboxError, match="invalid argument"):
            sandbox.wrap_argv([], _spec(tmp_path))
        with pytest.raises(AgentSandboxError, match="invalid argument"):
            sandbox.wrap_argv(["bad\x00arg"], _spec(tmp_path))


class TestLinuxBwrapSandbox:
    def test_share_net_is_permanently_diagnostic(self, tmp_path: Path) -> None:
        spec = _authorizing_spec(tmp_path)

        assert LinuxBwrapSandbox().is_authorizing(spec) is False

    def test_wrap_argv_shape(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/bwrap")
        spec = _spec(tmp_path)
        sandbox = LinuxBwrapSandbox()
        wrapped = sandbox.wrap_argv(["/usr/bin/python3", "agent.py"], spec)
        assert wrapped[0] == "/usr/bin/bwrap"
        snapshot = str(spec.snapshot_root.resolve())
        work = str(spec.agent_work.resolve())
        state = str(spec.state_dir.resolve())
        assert f"--ro-bind\0{snapshot}\0{snapshot}" in "\0".join(wrapped)
        assert f"--bind\0{work}\0{work}" in "\0".join(wrapped)
        assert "--unshare-net" in wrapped
        assert "--share-net" not in wrapped
        assert state not in wrapped
        assert wrapped[-2:] == ["/usr/bin/python3", "agent.py"]

    def test_endpoint_shares_network(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/bwrap")
        spec = _spec(tmp_path, endpoint=("203.0.113.10", 443))
        wrapped = LinuxBwrapSandbox().wrap_argv(["/bin/true"], spec)
        assert "--share-net" in wrapped
        assert "--unshare-net" not in wrapped

    def test_missing_bwrap_is_unavailable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(shutil, "which", lambda name: None)
        with pytest.raises(AgentSandboxUnavailable, match="bwrap"):
            LinuxBwrapSandbox().wrap_argv(["/bin/true"], _spec(tmp_path))


class TestUnsandboxedAgent:
    def test_degraded_identity_and_passthrough(self, tmp_path: Path) -> None:
        sandbox = UnsandboxedAgent()
        assert sandbox.degraded is True
        assert sandbox.name == "unsandboxed"
        assert sandbox.probe(_spec(tmp_path)) is None
        argv = ["/bin/echo", "hello"]
        assert sandbox.wrap_argv(argv, _spec(tmp_path)) == argv

    def test_unsandboxed_runner_is_never_authorizing(self, tmp_path: Path) -> None:
        assert UnsandboxedAgent().is_authorizing(_authorizing_spec(tmp_path)) is False


class TestSelectSandbox:
    def test_darwin_probe_pass_returns_seatbelt(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(agent_sandbox.platform, "system", lambda: "Darwin")
        monkeypatch.setattr(MacOSSeatbeltSandbox, "probe", lambda self, spec: None)
        selected = select_sandbox(_spec(tmp_path), allow_unsandboxed=False)
        assert isinstance(selected, MacOSSeatbeltSandbox)
        assert selected.degraded is False

    def test_linux_probe_pass_returns_bwrap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(agent_sandbox.platform, "system", lambda: "Linux")
        monkeypatch.setattr(LinuxBwrapSandbox, "probe", lambda self, spec: None)
        selected = select_sandbox(_spec(tmp_path), allow_unsandboxed=False)
        assert isinstance(selected, LinuxBwrapSandbox)

    def test_failed_probe_without_escape_hatch_refuses_startup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(agent_sandbox.platform, "system", lambda: "Darwin")

        def fail(self: MacOSSeatbeltSandbox, spec: SandboxSpec) -> None:
            raise AgentSandboxUnavailable("probe says no")

        monkeypatch.setattr(MacOSSeatbeltSandbox, "probe", fail)
        with pytest.raises(AgentSandboxUnavailable, match="probe says no"):
            select_sandbox(_spec(tmp_path), allow_unsandboxed=False)

    def test_failed_probe_with_escape_hatch_returns_degraded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(agent_sandbox.platform, "system", lambda: "Darwin")

        def fail(self: MacOSSeatbeltSandbox, spec: SandboxSpec) -> None:
            raise AgentSandboxUnavailable("probe says no")

        monkeypatch.setattr(MacOSSeatbeltSandbox, "probe", fail)
        selected = select_sandbox(_spec(tmp_path), allow_unsandboxed=True)
        assert isinstance(selected, UnsandboxedAgent)
        assert selected.degraded is True

    def test_unsupported_platform(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(agent_sandbox.platform, "system", lambda: "FreeBSD")
        with pytest.raises(AgentSandboxUnavailable, match="unsupported platform"):
            select_sandbox(_spec(tmp_path), allow_unsandboxed=False)
        selected = select_sandbox(_spec(tmp_path), allow_unsandboxed=True)
        assert isinstance(selected, UnsandboxedAgent)


class TestMinimalEnv:
    def test_whitelist_only(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "must-not-leak")
        monkeypatch.setenv("OPENAI_API_KEY", "must-not-leak")
        spec = _spec(tmp_path)
        env = minimal_env(spec, None)
        assert set(env) == {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL"}
        assert env["TMPDIR"] == str(spec.agent_work)
        assert env["HOME"] == str(spec.agent_work)
        assert "must-not-leak" not in env.values()

    def test_only_named_api_key_passes_through(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("MODEL_API_KEY", "secret-token")
        monkeypatch.setenv("OTHER_API_KEY", "must-not-leak")
        env = minimal_env(_spec(tmp_path), "MODEL_API_KEY")
        assert env["MODEL_API_KEY"] == "secret-token"
        assert "OTHER_API_KEY" not in env
        assert set(env) == {"PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "MODEL_API_KEY"}

    def test_missing_api_key_is_omitted(self, tmp_path: Path) -> None:
        os.environ.pop("DEFINITELY_MISSING_KEY", None)
        env = minimal_env(_spec(tmp_path), "DEFINITELY_MISSING_KEY")
        assert "DEFINITELY_MISSING_KEY" not in env

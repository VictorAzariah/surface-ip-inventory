"""Mocked unit tests for surface_ip_inventory.updater and `--update` CLI option."""

from __future__ import annotations

import subprocess
from pathlib import Path

import httpx
import pytest

from surface_ip_inventory import cli
from surface_ip_inventory.updater import (
    UpdateResult,
    find_git_repo_root,
    is_externally_managed,
    parse_version,
    update_from_git,
    update_from_github_release,
)


def _proc(stdout: str = "", stderr: str = "", returncode: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


def test_parse_version() -> None:
    assert parse_version("v1.2.3") == (1, 2, 3)
    assert parse_version("1.2") == (1, 2, 0)
    assert parse_version("invalid") is None


def test_update_from_git_already_up_to_date(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()

    def fake_run(cmd, **_kwargs):
        key = tuple(cmd[:3])
        if key == ("git", "status", "--porcelain"):
            return _proc("")
        if key == ("git", "rev-parse", "--abbrev-ref"):
            return _proc("main\n")
        if key == ("git", "fetch", "--tags"):
            return _proc("")
        if key == ("git", "rev-parse", "--verify"):
            return _proc("abc123\n")
        if key == ("git", "rev-parse", "--short"):
            return _proc("abc1234\n")
        if key == ("git", "rev-list", "--left-right"):
            return _proc("0\t0\n")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    res = update_from_git(tmp_path, run_fn=fake_run, which_fn=lambda _: "/usr/bin/git")
    assert res.ok is True
    assert res.updated is False
    assert "Already up to date" in res.message


def test_update_from_git_fast_forwards_and_refreshes_deps(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / "setup.py").write_text("", encoding="utf-8")
    init_dir = tmp_path / "surface_ip_inventory"
    init_dir.mkdir()
    (init_dir / "__init__.py").write_text('__version__ = "1.3.0"\n', encoding="utf-8")

    calls: list[list[str]] = []
    short_calls = 0

    def fake_run(cmd, **_kwargs):
        nonlocal short_calls
        calls.append(cmd)
        if cmd[:3] == ["git", "status", "--porcelain"]:
            return _proc("")
        if cmd[:3] == ["git", "rev-parse", "--abbrev-ref"]:
            return _proc("main\n")
        if cmd[:3] == ["git", "fetch", "--tags"]:
            return _proc("")
        if cmd[:3] == ["git", "rev-parse", "--verify"]:
            return _proc("def567\n")
        if cmd[:3] == ["git", "rev-parse", "--short"]:
            short_calls += 1
            return _proc("abc1234\n" if short_calls == 1 else "def5678\n")
        if cmd[:3] == ["git", "rev-list", "--left-right"]:
            return _proc("0\t2\n")
        if cmd[:2] == ["git", "log"]:
            return _proc("def5678 Add new feature\n111aaaa Fix bug\n")
        if cmd[:2] == ["git", "diff"]:
            return _proc("requirements.txt\nsurface_ip_inventory/cli.py\n")
        if cmd[:3] == ["git", "pull", "--ff-only"]:
            return _proc("Fast-forward\n")
        if cmd[1:4] == ["-m", "pip", "install"]:
            return _proc("Successfully installed\n")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    res = update_from_git(
        tmp_path,
        run_fn=fake_run,
        which_fn=lambda _: "/usr/bin/git",
        python_executable="python",
        externally_managed=False,
        editable=True,
    )
    assert res.ok is True
    assert res.updated is True
    assert "abc1234" in res.message and "def5678" in res.message
    assert "v1.3.0" in res.message
    assert any(cmd[:3] == ["git", "pull", "--ff-only"] for cmd in calls)
    assert any(cmd[:5] == ["python", "-m", "pip", "install", "-e"] for cmd in calls)


def test_update_from_git_refuses_dirty_tree(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()

    def fake_run(cmd, **_kwargs):
        if cmd[:3] == ["git", "status", "--porcelain"]:
            return _proc(" M README.md\n")
        raise AssertionError(f"Should stop before {cmd}")

    res = update_from_git(tmp_path, run_fn=fake_run, which_fn=lambda _: "/usr/bin/git")
    assert res.ok is False
    assert "uncommitted changes" in res.message


def test_update_from_git_refuses_diverged_branch(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()

    def fake_run(cmd, **_kwargs):
        if cmd[:3] == ["git", "status", "--porcelain"]:
            return _proc("")
        if cmd[:3] == ["git", "rev-parse", "--abbrev-ref"]:
            return _proc("main\n")
        if cmd[:3] == ["git", "fetch", "--tags"]:
            return _proc("")
        if cmd[:3] == ["git", "rev-parse", "--verify"]:
            return _proc("hash\n")
        if cmd[:3] == ["git", "rev-parse", "--short"]:
            return _proc("abc1234\n")
        if cmd[:3] == ["git", "rev-list", "--left-right"]:
            return _proc("1\t2\n")
        raise AssertionError(f"Should stop before {cmd}")

    res = update_from_git(tmp_path, run_fn=fake_run, which_fn=lambda _: "/usr/bin/git")
    assert res.ok is False
    assert "diverged" in res.message


def test_update_from_github_release_up_to_date() -> None:
    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"tag_name": "v1.2.0"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = update_from_github_release(current_version="1.2.0", client=client)

    assert res.ok is True
    assert res.updated is False
    assert "Already up to date" in res.message


def test_update_from_github_release_upgrades_via_pip() -> None:
    ran: list[list[str]] = []

    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "tag_name": "v1.5.0",
                "html_url": "https://github.com/VictorAzariah/surface-ip-inventory/releases/tag/v1.5.0",
            },
        )

    def fake_run(cmd, **_kwargs):
        ran.append(cmd)
        return _proc("Successfully installed")

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = update_from_github_release(
            current_version="1.2.0",
            client=client,
            run_fn=fake_run,
            python_executable="python",
            env_prefix="/usr/local",
            externally_managed=False,
        )

    assert res.ok is True
    assert res.updated is True
    assert "v1.5.0" in res.message
    assert ran == [
        [
            "python",
            "-m",
            "pip",
            "install",
            "--upgrade",
            "git+https://github.com/VictorAzariah/surface-ip-inventory.git",
        ]
    ]


def test_update_from_github_release_pipx_hint() -> None:
    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"tag_name": "v2.0.0"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = update_from_github_release(
            current_version="1.2.0",
            client=client,
            env_prefix="/home/user/.local/pipx/venvs/surface-ip-inventory",
        )

    assert res.ok is True
    assert res.updated is False
    assert "pipx upgrade surface-ip-inventory" in res.message


def test_cli_update_flag(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    seen: dict[str, bool] = {}

    def fake_update(*, break_system_packages: bool = False):
        seen["break"] = break_system_packages
        return UpdateResult(ok=True, updated=False, message="Already up to date (v1.3.1).")

    monkeypatch.setattr(cli, "perform_update", fake_update)
    code = cli.main(["--update"])
    out = capsys.readouterr().out
    assert code == 0
    assert seen["break"] is False
    assert "Already up to date" in out


def test_find_git_repo_root_falls_back_to_cwd(tmp_path: Path) -> None:
    fake_site_packages = tmp_path / "site-packages"
    fake_site_packages.mkdir()
    fake_repo = tmp_path / "tools" / "surface-ip-inventory"
    (fake_repo / ".git").mkdir(parents=True)
    (fake_repo / "surface_ip_inventory").mkdir(parents=True)
    (fake_repo / "surface_ip_inventory" / "__init__.py").write_text('__version__ = "1.3.1"\n', encoding="utf-8")

    assert find_git_repo_root(start=fake_site_packages, cwd=fake_repo) == fake_repo.resolve()
    assert find_git_repo_root(start=fake_site_packages, cwd=fake_site_packages) is None


def test_is_externally_managed_respects_venv(tmp_path: Path) -> None:
    (tmp_path / "EXTERNALLY-MANAGED").write_text("[externally-managed]\n", encoding="utf-8")
    assert is_externally_managed(stdlib_path=str(tmp_path), prefix="/usr", base_prefix="/usr") is True
    assert is_externally_managed(stdlib_path=str(tmp_path), prefix="/tmp/venv", base_prefix="/usr") is False


def test_update_from_github_release_handles_pep668_gracefully() -> None:
    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"tag_name": "v1.4.0"})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = update_from_github_release(
            current_version="1.3.1",
            client=client,
            externally_managed=True,
            break_system_packages=False,
        )

    assert res.ok is False
    assert "externally managed" in " ".join(res.details).lower()
    assert any("pipx install --force" in line for line in res.details)
    assert any("--break-system-packages" in line for line in res.details)


def test_update_from_github_release_allows_explicit_break_system_packages() -> None:
    ran: list[list[str]] = []

    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"tag_name": "v1.4.0"})

    def fake_run(cmd, **_kwargs):
        ran.append(cmd)
        return _proc("ok")

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = update_from_github_release(
            current_version="1.3.1",
            client=client,
            run_fn=fake_run,
            python_executable="python3",
            externally_managed=True,
            break_system_packages=True,
        )

    assert res.ok is True
    assert res.updated is True
    assert "--break-system-packages" in ran[0]


def test_update_from_git_non_editable_pep668_pulls_and_guides(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / "setup.py").write_text("", encoding="utf-8")
    (tmp_path / "surface_ip_inventory").mkdir()
    (tmp_path / "surface_ip_inventory" / "__init__.py").write_text('__version__ = "1.4.0"\n', encoding="utf-8")

    short_calls = 0

    def fake_run(cmd, **_kwargs):
        nonlocal short_calls
        if cmd[:3] == ["git", "status", "--porcelain"]:
            return _proc("")
        if cmd[:3] == ["git", "rev-parse", "--abbrev-ref"]:
            return _proc("main\n")
        if cmd[:3] == ["git", "fetch", "--tags"]:
            return _proc("")
        if cmd[:3] == ["git", "rev-parse", "--verify"]:
            return _proc("def\n")
        if cmd[:3] == ["git", "rev-parse", "--short"]:
            short_calls += 1
            return _proc("abc1234\n" if short_calls == 1 else "def5678\n")
        if cmd[:3] == ["git", "rev-list", "--left-right"]:
            return _proc("0\t1\n")
        if cmd[:2] == ["git", "log"]:
            return _proc("def5678 Update\n")
        if cmd[:2] == ["git", "diff"]:
            return _proc("surface_ip_inventory/cli.py\n")
        if cmd[:3] == ["git", "pull", "--ff-only"]:
            return _proc("Fast-forward\n")
        raise AssertionError(f"Should not invoke pip without opt-in: {cmd}")

    res = update_from_git(
        tmp_path,
        run_fn=fake_run,
        which_fn=lambda _: "/usr/bin/git",
        externally_managed=True,
        editable=False,
        break_system_packages=False,
    )

    assert res.ok is True
    assert res.updated is True
    assert any("externally managed" in line.lower() for line in res.details)
    assert any("pipx install --force" in line for line in res.details)

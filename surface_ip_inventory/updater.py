"""Self-update helper supporting git clones, virtualenvs, pipx, and PEP 668 Linux systems."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import sysconfig
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from surface_ip_inventory import __version__

GITHUB_REPO = "VictorAzariah/surface-ip-inventory"
GITHUB_GIT_URL = f"git+https://github.com/{GITHUB_REPO}.git"
GITHUB_LATEST_RELEASE_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
DEPENDENCY_FILES = frozenset({"requirements.txt", "setup.py", "pyproject.toml"})

RunFn = Callable[..., subprocess.CompletedProcess[str]]


@dataclass(frozen=True)
class UpdateResult:
    """Outcome of an update check/apply operation."""

    ok: bool
    updated: bool
    message: str
    details: tuple[str, ...] = ()


def parse_version(raw: str) -> tuple[int, ...] | None:
    """Parse a semantic version string (e.g. 'v1.2.0' or '1.2.0') into an int tuple."""
    cleaned = raw.strip().lstrip("vV")
    match = re.match(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?", cleaned)
    if not match:
        return None
    return tuple(int(part) if part is not None else 0 for part in match.groups())


def _is_this_repo(path: Path) -> bool:
    return (path / ".git").exists() and (path / "surface_ip_inventory" / "__init__.py").is_file()


def _is_editable_install(repo_root: Path) -> bool:
    try:
        Path(__file__).resolve().relative_to(repo_root.resolve())
        return True
    except ValueError:
        return False


def find_git_repo_root(start: Path | None = None, cwd: Path | None = None) -> Path | None:
    """Locate the surface-ip-inventory git checkout from module path or current directory."""
    module_root = (start or Path(__file__).resolve().parents[1]).resolve()
    if _is_this_repo(module_root):
        return module_root

    working_dir = (cwd or Path.cwd()).resolve()
    if _is_this_repo(working_dir):
        return working_dir
    return None


def _is_pipx_env(prefix: str | None = None) -> bool:
    path_str = (prefix if prefix is not None else sys.prefix).replace("\\", "/").lower()
    return "/pipx/venvs/" in path_str


def is_externally_managed(
    *,
    stdlib_path: str | None = None,
    prefix: str | None = None,
    base_prefix: str | None = None,
) -> bool:
    """Return True on PEP 668 externally-managed system Python (e.g. Kali/Debian)."""
    eff_prefix = prefix if prefix is not None else sys.prefix
    eff_base = base_prefix if base_prefix is not None else sys.base_prefix
    if eff_prefix != eff_base:
        # Virtual environments and pipx environments are isolated, not externally managed.
        return False
    stdlib = stdlib_path if stdlib_path is not None else sysconfig.get_path("stdlib")
    if not stdlib:
        return False
    return (Path(stdlib) / "EXTERNALLY-MANAGED").is_file()


def _pep668_instructions(target: str, *, include_git_note: bool = False) -> tuple[str, ...]:
    lines: list[str] = []
    if include_git_note:
        lines.append("Git repository updated, but Python environment is externally managed (PEP 668).")
    else:
        lines.append("This Python environment is externally managed (PEP 668, e.g. Kali Linux / Debian).")
    lines.extend(
        [
            "Choose one of the following to finish updating:",
            f'  1) Recommended (isolated): pipx install --force "{GITHUB_GIT_URL}"',
            f'  2) Virtual environment   : python3 -m venv .venv && .venv/bin/pip install "{target}"',
            "  3) Explicit opt-in       : surface-ip-inventory --update --break-system-packages",
        ]
    )
    return tuple(lines)


def _run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    timeout: int = 60,
    run_fn: RunFn = subprocess.run,
) -> subprocess.CompletedProcess[str]:
    return run_fn(
        cmd,
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _read_version_from_file(repo_root: Path) -> str | None:
    init_file = repo_root / "surface_ip_inventory" / "__init__.py"
    if not init_file.is_file():
        return None
    text = init_file.read_text(encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', text, re.MULTILINE)
    return match.group(1) if match else None


def update_from_git(
    repo_root: Path,
    *,
    run_fn: RunFn = subprocess.run,
    which_fn: Callable[[str], str | None] = shutil.which,
    python_executable: str = sys.executable,
    break_system_packages: bool = False,
    externally_managed: bool | None = None,
    editable: bool | None = None,
) -> UpdateResult:
    """Safely fetch and fast-forward updates inside a git checkout."""
    if not which_fn("git"):
        return UpdateResult(
            ok=False,
            updated=False,
            message="git executable not found in PATH. Install git or upgrade with pip.",
        )

    try:
        status_proc = _run_cmd(["git", "status", "--porcelain"], cwd=repo_root, run_fn=run_fn)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return UpdateResult(ok=False, updated=False, message=f"Failed to check git status: {exc}")

    if status_proc.returncode != 0:
        err = (status_proc.stderr or status_proc.stdout).strip()
        return UpdateResult(ok=False, updated=False, message=f"git status failed: {err}")

    if status_proc.stdout.strip():
        return UpdateResult(
            ok=False,
            updated=False,
            message=(
                "Local uncommitted changes detected. Commit or stash your changes before running --update."
            ),
        )

    try:
        branch_proc = _run_cmd(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_root, run_fn=run_fn
        )
        branch = branch_proc.stdout.strip() if branch_proc.returncode == 0 else "main"
        if not branch or branch == "HEAD":
            return UpdateResult(
                ok=False,
                updated=False,
                message="Repository is in a detached HEAD state. Switch to a branch (e.g. main) before updating.",
            )

        fetch_proc = _run_cmd(
            ["git", "fetch", "--tags", "origin"], cwd=repo_root, timeout=60, run_fn=run_fn
        )
        if fetch_proc.returncode != 0:
            err = (fetch_proc.stderr or fetch_proc.stdout).strip()
            return UpdateResult(ok=False, updated=False, message=f"git fetch failed: {err}")

        remote_ref = f"origin/{branch}"
        verify_ref = _run_cmd(
            ["git", "rev-parse", "--verify", remote_ref], cwd=repo_root, run_fn=run_fn
        )
        if verify_ref.returncode != 0:
            remote_ref = "origin/main"
            verify_main = _run_cmd(
                ["git", "rev-parse", "--verify", remote_ref], cwd=repo_root, run_fn=run_fn
            )
            if verify_main.returncode != 0:
                return UpdateResult(
                    ok=False,
                    updated=False,
                    message=f"Remote branch origin/{branch} (and origin/main) not found.",
                )

        old_head_proc = _run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=repo_root, run_fn=run_fn)
        old_short = old_head_proc.stdout.strip() or "unknown"

        counts_proc = _run_cmd(
            ["git", "rev-list", "--left-right", "--count", f"HEAD...{remote_ref}"],
            cwd=repo_root,
            run_fn=run_fn,
        )
        if counts_proc.returncode != 0:
            err = (counts_proc.stderr or counts_proc.stdout).strip()
            return UpdateResult(ok=False, updated=False, message=f"Could not compare commits: {err}")

        parts = counts_proc.stdout.strip().split()
        if len(parts) != 2 or not all(p.isdigit() for p in parts):
            return UpdateResult(
                ok=False,
                updated=False,
                message=f"Unexpected git rev-list output: {counts_proc.stdout.strip()!r}",
            )
        ahead, behind = int(parts[0]), int(parts[1])

        if behind == 0:
            return UpdateResult(
                ok=True,
                updated=False,
                message=f"Already up to date (v{__version__}, commit {old_short}).",
            )

        if ahead > 0:
            return UpdateResult(
                ok=False,
                updated=False,
                message=(
                    f"Local branch has diverged from {remote_ref} ({ahead} ahead, {behind} behind). "
                    "Pull or rebase manually to avoid overwriting local commits."
                ),
            )

        log_proc = _run_cmd(
            ["git", "log", "--oneline", "--max-count=10", f"HEAD..{remote_ref}"],
            cwd=repo_root,
            run_fn=run_fn,
        )
        incoming = tuple(line.strip() for line in log_proc.stdout.splitlines() if line.strip())

        diff_proc = _run_cmd(
            ["git", "diff", "--name-only", f"HEAD..{remote_ref}"],
            cwd=repo_root,
            run_fn=run_fn,
        )
        changed_files = {line.strip() for line in diff_proc.stdout.splitlines() if line.strip()}

        pull_branch = remote_ref.split("/", 1)[1]
        pull_proc = _run_cmd(
            ["git", "pull", "--ff-only", "origin", pull_branch],
            cwd=repo_root,
            timeout=60,
            run_fn=run_fn,
        )
        if pull_proc.returncode != 0:
            err = (pull_proc.stderr or pull_proc.stdout).strip()
            return UpdateResult(ok=False, updated=False, message=f"git pull failed: {err}")

        new_head_proc = _run_cmd(["git", "rev-parse", "--short", "HEAD"], cwd=repo_root, run_fn=run_fn)
        new_short = new_head_proc.stdout.strip() or "unknown"
        new_version = _read_version_from_file(repo_root) or __version__

        is_editable = editable if editable is not None else _is_editable_install(repo_root)
        needs_reinstall = (not is_editable) or bool(changed_files & DEPENDENCY_FILES)
        env_managed = (
            externally_managed if externally_managed is not None else is_externally_managed()
        )

        details: list[str] = list(incoming)
        if needs_reinstall:
            if env_managed and not break_system_packages:
                details.extend(_pep668_instructions(".", include_git_note=True))
            else:
                if (repo_root / "setup.py").is_file() or (repo_root / "pyproject.toml").is_file():
                    pip_cmd = [python_executable, "-m", "pip", "install"]
                    if is_editable:
                        pip_cmd.extend(["-e", str(repo_root)])
                    else:
                        pip_cmd.append(str(repo_root))
                else:
                    pip_cmd = [
                        python_executable,
                        "-m",
                        "pip",
                        "install",
                        "-r",
                        str(repo_root / "requirements.txt"),
                    ]
                if break_system_packages:
                    pip_cmd.append("--break-system-packages")

                pip_proc = _run_cmd(pip_cmd, cwd=repo_root, timeout=180, run_fn=run_fn)
                if pip_proc.returncode != 0:
                    err = (pip_proc.stderr or pip_proc.stdout).strip()
                    if "externally-managed-environment" in err.lower():
                        details.extend(_pep668_instructions(".", include_git_note=True))
                    else:
                        details.append(f"Warning: Code updated, but pip refresh failed: {err}")
                else:
                    details.append("Installed package and dependencies updated successfully.")

        return UpdateResult(
            ok=True,
            updated=True,
            message=(
                f"Updated from {old_short} to {new_short} "
                f"(v{__version__} -> v{new_version}, {behind} commit(s))."
            ),
            details=tuple(details),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return UpdateResult(ok=False, updated=False, message=f"Update failed: {exc}")


def update_from_github_release(
    *,
    current_version: str = __version__,
    client: httpx.Client | None = None,
    run_fn: RunFn = subprocess.run,
    python_executable: str = sys.executable,
    env_prefix: str | None = None,
    break_system_packages: bool = False,
    externally_managed: bool | None = None,
) -> UpdateResult:
    """Check GitHub Releases and upgrade a pip-installed copy when newer."""
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": f"surface-ip-inventory/{current_version}",
    }
    owns_client = client is None
    http_client = client or httpx.Client(timeout=15.0, headers=headers)
    try:
        response = http_client.get(GITHUB_LATEST_RELEASE_URL, headers=headers)
    except httpx.HTTPError as exc:
        return UpdateResult(ok=False, updated=False, message=f"Failed to reach GitHub API: {exc}")
    finally:
        if owns_client:
            http_client.close()

    if response.status_code >= 400:
        return UpdateResult(
            ok=False,
            updated=False,
            message=f"GitHub release check failed (HTTP {response.status_code}).",
        )

    try:
        payload: Any = response.json()
    except ValueError:
        return UpdateResult(ok=False, updated=False, message="Malformed JSON from GitHub API.")

    if not isinstance(payload, dict) or not isinstance(payload.get("tag_name"), str):
        return UpdateResult(ok=False, updated=False, message="GitHub release response missing tag_name.")

    latest_tag = payload["tag_name"].strip()
    latest_ver = parse_version(latest_tag)
    current_ver = parse_version(current_version)
    if latest_ver is None or current_ver is None:
        return UpdateResult(
            ok=False,
            updated=False,
            message=f"Could not compare versions (current={current_version!r}, latest={latest_tag!r}).",
        )

    if latest_ver <= current_ver:
        return UpdateResult(
            ok=True,
            updated=False,
            message=f"Already up to date (v{current_version}; latest release is {latest_tag}).",
        )

    if _is_pipx_env(env_prefix):
        return UpdateResult(
            ok=True,
            updated=False,
            message=(
                f"Update available: v{current_version} -> {latest_tag}. "
                "Run `pipx upgrade surface-ip-inventory` to update."
            ),
        )

    env_managed = (
        externally_managed
        if externally_managed is not None
        else is_externally_managed(prefix=env_prefix)
    )
    if env_managed and not break_system_packages:
        return UpdateResult(
            ok=False,
            updated=False,
            message=f"Update available: v{current_version} -> {latest_tag}, but automatic pip upgrade was skipped.",
            details=_pep668_instructions(GITHUB_GIT_URL),
        )

    pip_cmd = [python_executable, "-m", "pip", "install", "--upgrade"]
    if break_system_packages:
        pip_cmd.append("--break-system-packages")
    pip_cmd.append(GITHUB_GIT_URL)

    try:
        pip_proc = _run_cmd(pip_cmd, timeout=180, run_fn=run_fn)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return UpdateResult(ok=False, updated=False, message=f"pip upgrade failed: {exc}")

    if pip_proc.returncode != 0:
        err = (pip_proc.stderr or pip_proc.stdout).strip()
        if "externally-managed-environment" in err.lower():
            return UpdateResult(
                ok=False,
                updated=False,
                message=f"Update available: v{current_version} -> {latest_tag}, but pip blocked system modification.",
                details=_pep668_instructions(GITHUB_GIT_URL),
            )
        return UpdateResult(ok=False, updated=False, message=f"pip upgrade failed: {err}")

    release_url = payload.get("html_url")
    details = (f"Release notes: {release_url}",) if isinstance(release_url, str) and release_url else ()
    return UpdateResult(
        ok=True,
        updated=True,
        message=f"Updated surface-ip-inventory from v{current_version} to {latest_tag}.",
        details=details,
    )


def perform_update(
    *,
    repo_root: Path | None = None,
    run_fn: RunFn = subprocess.run,
    which_fn: Callable[[str], str | None] = shutil.which,
    client: httpx.Client | None = None,
    break_system_packages: bool = False,
) -> UpdateResult:
    """Automatically update from GitHub via git pull (source checkout) or pip (package install)."""
    detected_root = repo_root if repo_root is not None else find_git_repo_root()
    if detected_root is not None and _is_this_repo(detected_root):
        return update_from_git(
            detected_root,
            run_fn=run_fn,
            which_fn=which_fn,
            break_system_packages=break_system_packages,
        )
    return update_from_github_release(
        client=client,
        run_fn=run_fn,
        break_system_packages=break_system_packages,
    )

"""Check the Clippy workflow locally without running third-party actions."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest


@pytest.fixture(scope="module")
def workflow(project_root: Path) -> str:
    # Match configuration lines like the release workflow tests do: CI only
    # installs pytest, so these checks do not require a YAML dependency.
    path = project_root / ".github" / "workflows" / "rust-clippy.yml"
    return "\n".join(
        line.split("#", 1)[0].rstrip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.split("#", 1)[0].strip()
    )


@pytest.fixture(scope="module")
def steps(workflow: str) -> list[str]:
    return re.split(r"(?m)^      - ", workflow)[1:]


@pytest.fixture(scope="module")
def clippy_run(steps: list[str]) -> tuple[int, str, list[str]]:
    for index, step in enumerate(steps):
        run = re.search(r"(?m)^        run: *(.*)((?:\n {10,}[^\n]+)*)", step)
        if run:
            command = shlex.split((run[1].strip("|>- ") + run[2]).strip())
            if command[:2] == ["cargo", "clippy"]:
                return index, step, command
    pytest.fail("Workflow has no cargo clippy step")


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_clippy_targets_main(workflow: str, event: str) -> None:
    branches = re.search(
        rf"(?m)^  {event}:\n    branches: *\[([^\n]+)\]$", workflow
    )
    assert branches, f"{event} must restrict the branches it runs on"
    assert shlex.split(branches[1]) == ["main"]


def test_clippy_runs_weekly(workflow: str) -> None:
    schedule = re.search(r"(?m)^  schedule:\n    - cron: *['\"]([^'\"]+)['\"]$", workflow)
    assert schedule, "Clippy must run even when no commits are pushed"
    minute, hour, day, month, weekday = schedule[1].split()
    assert 0 <= int(minute) <= 59 and 0 <= int(hour) <= 23
    assert (day, month) == ("*", "*") and 0 <= int(weekday) <= 6


def test_clippy_prepares_tools_before_analysis(
    steps: list[str], clippy_run: tuple[int, str, list[str]]
) -> None:
    index, _, _ = clippy_run
    setup = "\n".join(steps[:index])
    assert re.search(r"(?m)^ *uses: actions/checkout@", setup)
    assert re.search(r"(?m)^          toolchain: stable$", setup)
    assert re.search(r"(?m)^          components: clippy$", setup)
    install = re.search(r"(?m)^        run: cargo install (.+)$", setup)
    assert install and {"clippy-sarif", "sarif-fmt"} <= set(shlex.split(install[1]))


def _working_directory(workflow: str, step: str) -> Path:
    configured = re.search(r"(?m)^        working-directory: (.+)$", step)
    default = re.search(
        r"(?m)^( *)defaults:\n\1  run:\n\1    working-directory: (.+)$", workflow
    )
    value = configured[1] if configured else default[2] if default else "."
    return Path(shlex.split(value)[0])


def test_clippy_can_find_the_rust_manifest(
    workflow: str, project_root: Path, clippy_run: tuple[int, str, list[str]]
) -> None:
    _, step, command = clippy_run
    cargo_args = command[:command.index("|")] if "|" in command else command
    workdir = _working_directory(workflow, step)
    manifest = Path("Cargo.toml")
    for index, arg in enumerate(cargo_args):
        if arg == "--manifest-path":
            manifest = Path(cargo_args[index + 1])
        elif arg.startswith("--manifest-path="):
            manifest = Path(arg.split("=", 1)[1])
    assert (project_root / workdir / manifest).resolve() == (
        project_root / "rust_silicon_shield" / "Cargo.toml"
    ), "Cargo must run in rust_silicon_shield or receive its manifest explicitly"


def test_clippy_upload_receives_the_generated_report(
    workflow: str, steps: list[str], clippy_run: tuple[int, str, list[str]]
) -> None:
    index, step, command = clippy_run
    first_pipe = command.index("|")
    assert "--all-features" in command[:first_pipe]
    assert "--message-format=json" in command[:first_pipe]
    pipeline = command[first_pipe + 1:]
    assert pipeline[:3] == ["clippy-sarif", "|", "tee"]
    assert pipeline[4:] == ["|", "sarif-fmt"]
    report = pipeline[3]
    assert Path(report).suffix == ".sarif"

    upload_steps = [
        candidate for candidate in steps[index + 1:]
        if re.search(r"(?m)^ *uses: github/codeql-action/upload-sarif@", candidate)
    ]
    assert len(upload_steps) == 1, "Upload must run after Clippy generates the report"
    sarif_file = re.search(r"(?m)^          sarif_file: (.+)$", upload_steps[0])
    assert sarif_file
    assert Path(shlex.split(sarif_file[1])[0]) == _working_directory(workflow, step) / report
    assert re.search(r"(?m)^          wait-for-processing: true$", upload_steps[0])


def test_clippy_findings_are_non_blocking(clippy_run: tuple[int, str, list[str]]) -> None:
    _, step, _ = clippy_run
    assert re.search(r"(?m)^        continue-on-error: true$", step)


def test_clippy_job_grants_the_sarif_upload_permission(workflow: str) -> None:
    job_permissions = re.search(r"(?m)^    permissions:\n((?:      [^\n]+\n)+)", workflow)
    assert job_permissions
    permissions = dict(line.strip().split(": ", 1) for line in job_permissions[1].splitlines())
    assert permissions.get("contents") == "read"
    assert {scope for scope, access in permissions.items() if access == "write"} == {
        "security-events"
    }


def test_clippy_actions_use_immutable_refs(workflow: str) -> None:
    action_refs = re.findall(r"(?m)^ +(?:- )?uses: (\S+)$", workflow)
    assert action_refs, "No action references found in the Clippy workflow"
    unpinned = [ref for ref in action_refs if not re.fullmatch(r"[^@]+@[0-9a-f]{40}", ref)]
    assert not unpinned, f"Pin actions to full commit SHAs: {', '.join(unpinned)}"

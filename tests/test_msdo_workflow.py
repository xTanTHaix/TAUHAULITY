"""Static contract tests for the MSDO workflow, without running GitHub Actions."""

import re
from pathlib import Path
from textwrap import dedent

import pytest


def _block(source: str, key: str) -> str:
    """Extract a direct, indented block in the workflow's YAML block style."""
    blocks = re.findall(rf"(?m)^{key}:[ \t]*\n((?:^ +[^\n]*\n?)*)", source)
    assert len(blocks) == 1 and blocks[0], f"Expected one nonempty {key!r} block"
    return dedent(blocks[0])


def _value(source: str, key: str) -> str:
    values = re.findall(rf"(?m)^{key}:[ \t]+([^\n]+)$", source)
    assert len(values) == 1, f"Expected one {key!r} value"
    return values[0].strip().strip("\"'")


@pytest.fixture(scope="module")
def workflow(project_root: Path) -> str:
    source = (project_root / ".github" / "workflows" / "msdo.yml").read_text(encoding="utf-8")
    # Keep these checks runnable in CI, which installs pytest but not PyYAML.
    return "\n".join(
        line.rstrip() for line in source.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )


@pytest.fixture(scope="module")
def scan_job(workflow: str) -> str:
    return _block(_block(workflow, "jobs"), "msdo")


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_msdo_limits_branch_events_to_main(workflow: str, event: str) -> None:
    config = _block(_block(workflow, "on"), event)
    # Reject extra filters, such as a paths rule that silently skips changes.
    assert re.fullmatch(r"branches: +\[ *(['\"]?)main\1 *\]", config.strip())


def test_msdo_runs_weekly_on_monday_morning_in_thailand(workflow: str) -> None:
    schedule = _block(_block(workflow, "on"), "schedule")
    assert re.fullmatch(r"- cron: +(['\"]?)0 2 \* \* 1\1", schedule.strip())


def test_msdo_scopes_write_permissions_to_security_events(workflow: str, scan_job: str) -> None:
    assert _block(workflow, "permissions").splitlines() == ["contents: read"]
    permissions = _block(scan_job, "permissions").splitlines()
    assert sorted(permissions) == ["actions: read", "contents: read", "security-events: write"]


def test_msdo_scans_checkout_and_uploads_its_sarif_even_on_failure(scan_job: str) -> None:
    assert _value(scan_job, "runs-on").startswith("ubuntu-")
    steps_source = _block(scan_job, "steps")
    steps = [dedent("  " + step) for step in re.split(r"(?m)^- ", steps_source)[1:]]

    def find_step(action: str) -> tuple[int, str]:
        matches = [
            (index, step) for index, step in enumerate(steps)
            if re.search(rf"(?m)^uses: +['\"]?{re.escape(action)}@", step)
        ]
        assert len(matches) == 1, f"Expected one step using {action}"
        return matches[0]

    checkout_index, _ = find_step("actions/checkout")
    scan_index, scan = find_step("microsoft/security-devops-action")
    upload_index, upload = find_step("github/codeql-action/upload-sarif")
    assert checkout_index < scan_index < upload_index

    tools = _value(_block(scan, "with"), "tools")
    assert sorted(tool.strip() for tool in tools.split(",")) == ["bandit", "checkov", "trivy"]
    scan_id = _value(scan, "id")
    assert _value(upload, "if") in {"always()", "${{ always() }}"}
    upload_inputs = _block(upload, "with")
    sarif_file = _value(upload_inputs, "sarif_file")
    assert sarif_file.startswith("${{") and sarif_file.endswith("}}")
    assert sarif_file[3:-2].strip() == f"steps.{scan_id}.outputs.sarifFile"
    assert _value(upload_inputs, "category") == "msdo"

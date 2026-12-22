"""The GitHub Actions workflow: what it runs and how its actions are pinned."""

from __future__ import annotations

import re
from typing import Any

import yaml

from tests.support import REPO

WORKFLOW = REPO / ".github" / "workflows" / "ci.yml"
TEXT = WORKFLOW.read_text(encoding="utf-8")
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)\s+#\s*(\S+)\s*$", re.M)


def test_every_action_is_pinned_to_a_full_commit_with_its_version_beside_it() -> None:
    assert TEXT.count("uses:") == 2
    assert USES.findall(TEXT) == [
        ("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "v7.0.1"),
        ("astral-sh/setup-uv@1db35dd8eee11c5894872e0b383ae6c406cf738d", "v10.4.0"),
    ]
    for reference, version in USES.findall(TEXT):
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", reference), reference
        assert re.fullmatch(r"v\d+\.\d+\.\d+", version), version


def test_the_workflow_only_reads_the_repository_and_uses_no_secrets() -> None:
    workflow: dict[Any, Any] = yaml.safe_load(TEXT)
    assert workflow["permissions"] == {"contents": "read"}
    assert "secrets." not in TEXT
    # PyYAML reads the key "on" as the boolean true.
    triggers: dict[str, Any] = workflow["on"] if "on" in workflow else workflow[True]
    assert set(triggers) == {"push", "pull_request"}
    (job,) = workflow["jobs"].values()
    assert "permissions" not in job
    assert job["strategy"]["matrix"]["python-version"] == ["3.11", "3.12", "3.13", "3.14"]
    steps = job["steps"]
    assert steps[0]["with"] == {"persist-credentials": False}
    assert [step.get("run") for step in steps if "run" in step] == [
        "uv sync --locked",
        "make check",
    ]

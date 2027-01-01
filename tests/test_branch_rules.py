"""Check the branch rules declaration against the workflows and the live rules."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import yaml

from scripts import check_branch_rules as rules

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github/workflows"


def declaration() -> dict[str, Any]:
    return rules.load(ROOT / ".github/branch-rules.json")


def live(branch: dict[str, Any], app_id: int) -> list[dict[str, Any]]:
    """Build the active rules that GitHub returns for a compliant branch."""
    active: list[dict[str, Any]] = [
        {
            "type": "required_status_checks",
            "parameters": {
                "strict_required_status_checks_policy": branch["strict"],
                "required_status_checks": [
                    {"context": check["context"], "integration_id": app_id}
                    for check in branch["checks"]
                ],
            },
        },
        {"type": "deletion"},
    ]
    if branch["non_fast_forward"]:
        active.append({"type": "non_fast_forward"})
    if methods := branch.get("merge_methods"):
        active.append({"type": "pull_request", "parameters": {"allowed_merge_methods": methods}})
    return active


class WorkflowCheckTest(unittest.TestCase):
    def copy_workflows(self, directory: Path) -> Path:
        target = directory / "workflows"
        target.mkdir()
        for path in WORKFLOWS.glob("*.yml"):
            (target / path.name).write_text(path.read_text())
        return target

    def edit(self, directory: Path, name: str, change: Any) -> None:
        path = directory / name
        data = yaml.safe_load(path.read_text())
        change(data)
        path.write_text(yaml.safe_dump(data))

    def test_repository_declaration_passes(self) -> None:
        self.assertEqual(rules.workflow_errors(declaration(), WORKFLOWS), [])

    def test_producer_must_run_on_pull_requests_to_the_branch(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workflows = self.copy_workflows(Path(directory))
            self.edit(
                workflows,
                "ci.yml",
                lambda data: data[True]["pull_request"].update({"branches": ["other"]}),
            )
            errors = rules.workflow_errors(declaration(), workflows)
        self.assertIn("dev: ci.yml does not run on pull_request for dev.", errors)

    def test_job_name_must_be_the_context(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workflows = self.copy_workflows(Path(directory))
            self.edit(
                workflows,
                "pr-title.yml",
                lambda data: data["jobs"]["lint-title"].update({"name": "Title"}),
            )
            self.edit(
                workflows,
                "ci.yml",
                lambda data: data["jobs"]["validate"].update(
                    {"name": "${{ github.event_name == 'push' && 'Validate' || 'Other' }}"}
                ),
            )
            errors = rules.workflow_errors(declaration(), workflows)
        self.assertIn("dev: job lint-title in pr-title.yml does not report Lint PR title.", errors)
        self.assertIn("dev: job validate in ci.yml does not report Validate.", errors)

    def test_missing_job_or_workflow_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workflows = self.copy_workflows(Path(directory))
            self.edit(workflows, "pr-title.yml", lambda data: data["jobs"].pop("lint-title"))
            self.edit(workflows, "ci.yml", lambda data: data["jobs"].pop("validate"))
            errors = rules.workflow_errors(declaration(), workflows)
        self.assertIn("dev: pr-title.yml has no job lint-title.", errors)
        self.assertIn("dev: ci.yml has no job validate.", errors)

    def test_soft_failure_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            workflows = self.copy_workflows(Path(directory))
            self.edit(
                workflows,
                "pr-title.yml",
                lambda data: data["jobs"]["lint-title"].update({"continue-on-error": True}),
            )
            errors = rules.workflow_errors(declaration(), workflows)
        self.assertIn("dev: job lint-title in pr-title.yml can fail without failing.", errors)


class DeclarationCheckTest(unittest.TestCase):
    def test_load_rejects_an_invalid_shape(self) -> None:
        cases: list[Any] = [
            [],
            {"app_id": "1", "branches": {}},
            {"app_id": 1, "branches": {"dev": {"strict": "no"}}},
            {"app_id": 1, "branches": {}, "extra": True},
        ]
        good = declaration()
        bad_check = copy.deepcopy(good)
        bad_check["branches"]["dev"]["checks"][0]["job"] = 3
        cases.append(bad_check)
        for methods in ([], "merge", ["other"]):
            bad_methods = copy.deepcopy(good)
            bad_methods["branches"]["main"]["merge_methods"] = methods
            cases.append(bad_methods)
        duplicate = copy.deepcopy(good)
        duplicate["branches"]["dev"]["checks"].append(duplicate["branches"]["dev"]["checks"][0])
        cases.append(duplicate)
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "rules.json"
                path.write_text(json.dumps(case))
                with self.assertRaises(ValueError):
                    rules.load(path)


class LiveCheckTest(unittest.TestCase):
    def check(self, active: dict[str, list[dict[str, Any]]]) -> list[str]:
        return rules.live_errors(declaration(), lambda branch: active[branch])

    def compliant(self) -> dict[str, list[dict[str, Any]]]:
        data = declaration()
        return {name: live(branch, data["app_id"]) for name, branch in data["branches"].items()}

    def test_matching_rules_pass(self) -> None:
        self.assertEqual(self.check(self.compliant()), [])

    def test_checks_split_across_rulesets_pass(self) -> None:
        active = self.compliant()
        first = active["dev"][0]["parameters"]["required_status_checks"]
        active["dev"].append(
            {
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": False,
                    "required_status_checks": [first.pop()],
                },
            }
        )
        self.assertEqual(self.check(active), [])

    def test_missing_extra_and_unbound_checks_fail(self) -> None:
        active = self.compliant()
        checks = active["dev"][0]["parameters"]["required_status_checks"]
        checks.pop(0)
        checks.append({"context": "Other"})
        checks.append({"context": "Lint PR title", "integration_id": 1})
        errors = self.check(active)
        self.assertIn("dev: required check Validate is missing.", errors)
        self.assertIn("dev: required check Other is not declared.", errors)
        self.assertIn("dev: required check Other is not bound to app 15368.", errors)
        self.assertIn("dev: required check Lint PR title is not bound to app 15368.", errors)

    def test_strict_queue_and_force_push_drift_fail(self) -> None:
        active = self.compliant()
        active["stage"][0]["parameters"]["strict_required_status_checks_policy"] = False
        active["stage"] = [rule for rule in active["stage"] if rule["type"] != "non_fast_forward"]
        active["stage"].append({"type": "merge_queue", "parameters": {}})
        self.assertEqual(
            self.check(active),
            [
                "stage: strict checks are False, but the declaration says True.",
                "stage: this repository uses no merge queue.",
                "stage: the force-push block is False, but the declaration says True.",
            ],
        )

    def test_a_promotion_branch_accepts_only_merge_commits(self) -> None:
        for name in ("stage", "main"):
            self.assertEqual(declaration()["branches"][name]["merge_methods"], ["merge"])
            active = self.compliant()
            active[name] = [rule for rule in active[name] if rule["type"] != "pull_request"]
            self.assertEqual(
                self.check(active),
                [
                    f"{name}: the merge methods are ['merge', 'rebase', 'squash'], "
                    "but the declaration says ['merge']."
                ],
            )

    def test_malformed_rules_fail(self) -> None:
        for broken in ([1], [{"type": "required_status_checks"}], [{"type": 2}]):
            with self.subTest(broken=broken):
                self.assertEqual(
                    self.check({**self.compliant(), "dev": broken}),  # type: ignore[dict-item]
                    ["dev: GitHub returned malformed rules."],
                )


class CommandTest(unittest.TestCase):
    base_sha = "a" * 40

    def run_command(
        self, pages: Any, fail: bool = False, live: bool = True, base: Any = None
    ) -> tuple[int, str]:
        """Run the check with a fake GitHub CLI and a fake Git. The base "" has no declaration."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "gh").write_text(
                "#!/bin/sh\n"
                'test -z "$FAKE_FAIL" || exit 1\n'
                'case "$*" in "api --paginate --slurp repos/owner/repo/rules/branches/"'
                '[dsm]*"?per_page=100") ;; *) exit 1;; esac\n'
                'case "$4" in */dev?*) ;; *) FAKE_DEV=$FAKE_PROMOTION;; esac\n'
                "printf '%s' \"$FAKE_DEV\"\n"
            )
            (root / "git").write_text(
                "#!/bin/sh\n"
                'case "$1 $2" in\n'
                '"ls-tree --name-only") test -z "$FAKE_BASE" || echo "$5";;\n'
                '"show $BRANCH_RULES_BASE_SHA:.github/branch-rules.json") '
                "printf '%s' \"$FAKE_BASE\";;\n"
                "*) exit 1;; esac\n"
            )
            for name in ("gh", "git"):
                (root / name).chmod(0o755)
            environment = {
                "PATH": f"{root}:{os.environ['PATH']}",
                "FAKE_FAIL": "1" if fail else "",
                "FAKE_DEV": json.dumps(pages),
                "FAKE_PROMOTION": json.dumps(self.pages("main")),
                "BRANCH_RULES_BASE_SHA": self.base_sha if base is not None else "",
                "FAKE_BASE": json.dumps(base) if base != "" else "",
            }
            argv = ["check_branch_rules", *(["--live", "--repo", "owner/repo"] if live else [])]
            stderr = io.StringIO()
            with (
                mock.patch.object(sys, "argv", argv),
                mock.patch.dict(os.environ, environment),
                contextlib.redirect_stderr(stderr),
            ):
                code = rules.main()
        return code, stderr.getvalue()

    def pages(self, branch: str = "dev") -> Any:
        data = declaration()
        return [live(data["branches"][branch], data["app_id"])]

    def test_live_check_uses_the_target_declaration_during_a_proposal(self) -> None:
        base = declaration()
        base["branches"]["dev"]["strict"] = True
        code, errors = self.run_command(self.pages(), base=base)
        self.assertEqual(code, 1)
        self.assertIn("dev: strict checks are False, but the declaration says True.", errors)

    def test_first_declaration_uses_the_proposal(self) -> None:
        self.assertEqual(self.run_command(self.pages(), base=""), (0, ""))
        self.assertEqual(self.run_command([[]], base="")[0], 1)

    def test_workflow_check_runs_without_the_api(self) -> None:
        self.assertEqual(self.run_command([], live=False), (0, ""))

    def test_compliant_rules_pass(self) -> None:
        self.assertEqual(self.run_command(self.pages()), (0, ""))

    def test_invalid_target_declaration_fails_the_live_check(self) -> None:
        code, errors = self.run_command(self.pages(), base={})
        self.assertEqual(code, 1)
        self.assertIn("The declaration needs exactly app_id and branches.", errors)

    def test_api_failure_and_invalid_output_fail(self) -> None:
        self.assertEqual(self.run_command(self.pages(), fail=True)[0], 1)
        code, errors = self.run_command({"dev": "not json", "main": []})
        self.assertEqual(code, 1)
        self.assertIn("dev: GitHub returned malformed rules.", errors)

    def test_live_check_needs_a_repository(self) -> None:
        environment = {
            key: value for key, value in os.environ.items() if key != "GITHUB_REPOSITORY"
        }
        with (
            mock.patch.object(sys, "argv", ["check_branch_rules", "--live"]),
            mock.patch.dict(os.environ, environment, clear=True),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as stopped,
        ):
            rules.main()
        self.assertEqual(stopped.exception.code, 2)


class WorkflowWiringTest(unittest.TestCase):
    def test_repository_checks_run_the_live_check_with_a_read_only_token(self) -> None:
        data = yaml.safe_load((WORKFLOWS / "ci.yml").read_text())
        self.assertEqual(data["permissions"], {"contents": "read"})
        job = data["jobs"]["checks"]
        self.assertNotIn("permissions", job)
        step = next(step for step in job["steps"] if step.get("name") == "Branch rules")
        self.assertEqual(step["run"], "make branch-rules-check LIVE=1")
        self.assertEqual(
            step["env"],
            {
                "GH_TOKEN": "${{ github.token }}",
                "BRANCH_RULES_BASE_SHA": ("${{ github.event.pull_request.base.sha }}"),
            },
        )
        self.assertNotIn("continue-on-error", step)


if __name__ == "__main__":
    unittest.main()

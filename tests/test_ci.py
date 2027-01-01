"""Check the lane selection and the aggregate result."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

from scripts import ci

NONE = dict.fromkeys(("python", "go", "go_race", "go_long", "platforms", "licenses"), False)
GO = {**NONE, "go": True, "go_race": True, "go_long": True, "platforms": True}
TOOLS = {**GO, "python": True}


class SelectionTest(unittest.TestCase):
    def test_known_paths_select_only_their_lanes(self) -> None:
        cases = {
            "README.md": NONE,
            "NOTICES": NONE,
            "doc/logos/logicng_logo_gopher.png": NONE,
            "docs/assets/documentation.css": NONE,
            ".release-please-manifest.json": NONE,
            ".ground-control.yaml": NONE,
            ".pre-commit-config.yaml": NONE,
            ".github/dependabot.yml": NONE,
            ".github/PULL_REQUEST_TEMPLATE.md": NONE,
            ".github/branch-rules.json": {**NONE, "python": True},
            ".github/workflows/codeql.yml": {**NONE, "python": True},
            "release-please-config.json": {**NONE, "python": True},
            "sonar-project.properties": {**NONE, "python": True},
            "styles/Autarchy/Modals.yml": {**NONE, "python": True},
            "tests/test_ci.py": {**NONE, "python": True},
            "scripts/ci.py": {**NONE, "python": True},
            "tools/bin/trivy": {**NONE, "python": True, "licenses": True},
            "tools/trivy/go.mod": {**NONE, "python": True, "licenses": True},
            "tools/grndctl/package-lock.json": {**NONE, "licenses": True},
            "sat/core.go": GO,
            "parser/LogicNGPropositional.g4": GO,
            "test/data/formulas/small.txt": GO,
            ".gitattributes": GO,
            "go.mod": {**GO, "licenses": True},
            ".github/workflows/ci.yml": TOOLS,
            ".github/actions/setup/action.yml": TOOLS,
            "Makefile": TOOLS,
            "mise.toml": TOOLS,
            "mise.lock": TOOLS,
            "uv.lock": ci.broad(),
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                self.assertEqual(ci.select_paths([path]), expected)
        self.assertEqual(ci.select_paths(["README.md", "scripts/ci.py"]), cases["scripts/ci.py"])

    def test_unknown_and_malformed_paths_select_every_lane(self) -> None:
        for path in (
            "new/main.py",
            "new/package.json",
            "/etc/passwd",
            "scripts/../x.md",
            "a\nb.md",
        ):
            with self.subTest(path=path):
                self.assertEqual(ci.select_paths([path]), ci.broad())

    def test_dev_pull_requests_and_pushes_select_affected_lanes(self) -> None:
        with mock.patch.object(ci, "changed_paths", return_value=["README.md"]):
            self.assertEqual(ci.build_plan("pull_request", "dev", "", "", full=False), NONE)
            self.assertEqual(ci.build_plan("pull_request", "dev", "", "", full=True), ci.broad())
            self.assertEqual(ci.build_plan("push", "dev", "", "", full=False), NONE)
            self.assertEqual(ci.build_plan("push", "stage", "", "", full=False), ci.broad())
            self.assertEqual(ci.build_plan("push", "", "", "", full=False), ci.broad())
            for branch in ("stage", "main"):
                self.assertEqual(
                    ci.build_plan("pull_request", branch, "", "", full=False), ci.broad()
                )
        self.assertEqual(
            ci.build_plan("pull_request", "dev", "bad", "", full=False),
            {**ci.broad(), "go_long": False, "platforms": False},
        )

    def test_each_selected_lane_has_a_reason(self) -> None:
        self.assertEqual(
            ci.path_reasons(["README.md", "scripts/ci.py"]), {"python": "changed 'scripts/ci.py'"}
        )
        self.assertEqual(
            ci.path_reasons(["new/main.py"]),
            dict.fromkeys(ci.LANES, "no lane owns 'new/main.py'"),
        )
        for event, branch, full, reason in (
            ("push", "", False, "not a selective dev event"),
            ("pull_request", "stage", False, "promotion to stage"),
            ("pull_request", "dev", True, "ci:full label"),
        ):
            with self.subTest(reason=reason):
                self.assertEqual(
                    ci.plan_reasons(event, branch, "bad", "", full=full), ci.every_lane(reason)
                )

    def test_promotion_lanes_do_not_run_on_a_pull_request_to_dev(self) -> None:
        with mock.patch.object(ci, "changed_paths", return_value=["sat/core.go"]):
            plans = {
                branch: ci.build_plan("pull_request", branch, "", "", full=False)
                for branch in ("dev", "stage", "main")
            }
        self.assertEqual(plans["dev"], {**NONE, "go": True, "go_race": True})
        self.assertEqual(plans["stage"], ci.broad())
        self.assertEqual(plans["main"], ci.broad())

    def test_changed_paths_include_both_sides_of_a_move_and_a_deletion(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*arguments: str) -> str:
                return subprocess.check_output(["git", *arguments], cwd=root, text=True).strip()

            def snapshot(*parents: str) -> str:
                git("add", "--all")
                return git(
                    "-c",
                    "commit.gpgsign=false",
                    "commit-tree",
                    git("write-tree"),
                    "-m",
                    "x",
                    *(item for parent in parents for item in ("-p", parent)),
                )

            git("init", "-q")
            git("config", "user.name", "Test")
            git("config", "user.email", "test@example.invalid")
            (root / "old.md").write_text("text\n")
            (root / "gone.md").write_text("gone\n")
            base = snapshot()
            (root / "old.md").rename(root / "new.md")
            (root / "gone.md").unlink()
            head = snapshot(base)
            with mock.patch.object(ci, "ROOT", root):
                paths = ci.changed_paths(base, head)
                self.assertIsNone(ci.changed_paths(base, "f" * 40))
        self.assertEqual(paths, ["gone.md", "new.md", "old.md"])


class VerificationTest(unittest.TestCase):
    def needs(self, plan: dict[str, bool]) -> dict[str, Any]:
        needs: dict[str, Any] = {
            name: {"result": "success", "outputs": {"result": "success"}} for name in ci.REQUIRED
        }
        for name, selected in plan.items():
            needs[name] = {"result": "success" if selected else "skipped", "outputs": {}}
        return needs

    def test_each_required_and_selected_job_must_succeed(self) -> None:
        for plan in (NONE, ci.broad()):
            self.assertTrue(ci.verify_results(plan, self.needs(plan)))
            for name in self.needs(plan):
                for result in ("success", "failure", "cancelled", "skipped", ""):
                    needs = self.needs(plan)
                    expected = needs[name]["result"]
                    needs[name]["result"] = result
                    with self.subTest(plan=plan, name=name, result=result):
                        self.assertEqual(ci.verify_results(plan, needs), result == expected)

    def test_incomplete_inputs_fail(self) -> None:
        good = self.needs(NONE)
        missing = {name: item for name, item in good.items() if name != "licenses"}
        unfinished = {**good, "codeql": {"result": "success", "outputs": {}}}
        cases: list[tuple[Any, Any]] = [
            (None, good),
            ({}, good),
            ({**NONE, "python": "false"}, good),
            (NONE, None),
            (NONE, missing),
            (NONE, {**good, "extra": {"result": "failure"}}),
            (NONE, unfinished),
        ]
        for plan, needs in cases:
            with self.subTest(plan=plan, needs=needs):
                self.assertFalse(ci.verify_results(plan, needs))


class CommandTest(unittest.TestCase):
    def run_command(self, command: str, environment: dict[str, str]) -> tuple[int, str]:
        stdout = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["ci", command]),
            mock.patch.dict(os.environ, environment),
            redirect_stdout(stdout),
            redirect_stderr(io.StringIO()),
        ):
            return ci.main(), stdout.getvalue()

    def test_plan_writes_the_lane_outputs(self) -> None:
        with tempfile.NamedTemporaryFile() as output:
            code, text = self.run_command(
                "plan", {"GITHUB_EVENT_NAME": "push", "GITHUB_OUTPUT": output.name}
            )
            lines = Path(output.name).read_text().splitlines()
        self.assertEqual((code, json.loads(text)), (0, ci.broad()))
        self.assertEqual(lines[1:], [f"{lane}=true" for lane in ci.LANES])

    def test_verify_returns_the_gate_result(self) -> None:
        needs = VerificationTest().needs(NONE)
        good = {"CI_PLAN": json.dumps(NONE), "CI_NEEDS": json.dumps(needs)}
        self.assertEqual(self.run_command("verify", good)[0], 0)
        self.assertEqual(self.run_command("verify", {**good, "CI_PLAN": "{"})[0], 1)


if __name__ == "__main__":
    unittest.main()

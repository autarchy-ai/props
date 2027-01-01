"""Run the workflow gate scripts against representative dependency results."""

from __future__ import annotations

import itertools
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

import yaml

from scripts import ci

ROOT = Path(__file__).resolve().parents[1]


def workflow(name: str) -> dict[Any, Any]:
    return yaml.safe_load((ROOT / ".github/workflows" / name).read_text())  # type: ignore[no-any-return]


class RunnerTest(unittest.TestCase):
    def test_each_job_uses_a_github_hosted_runner(self) -> None:
        # A public repository must not run pull request code on a private runner.
        for file in sorted((ROOT / ".github/workflows").glob("*.yml")):
            for name, job in workflow(file.name)["jobs"].items():
                if "uses" in job:
                    continue
                with self.subTest(workflow=file.name, job=name):
                    if (file.name, name) == ("ci.yml", "platforms"):
                        self.assertEqual(job["runs-on"], "${{ matrix.os }}")
                        self.assertEqual(
                            job["strategy"]["matrix"], {"os": ["macos-latest", "windows-latest"]}
                        )
                    else:
                        self.assertEqual(job["runs-on"], "ubuntu-24.04")

    def test_each_gate_failure_cancels_the_run_with_least_authority(self) -> None:
        jobs = workflow("ci.yml")["jobs"]
        gates = jobs["validate"]["needs"]
        cancels = {name: job for name, job in jobs.items() if name.startswith("cancel_after_")}
        # One cancel job waits on each gate, so no job holds a runner only to watch the run.
        self.assertEqual(sorted(cancels), sorted(f"cancel_after_{gate}" for gate in gates))
        for gate in gates:
            job = cancels[f"cancel_after_{gate}"]
            self.assertEqual(job["needs"], [gate])
            self.assertEqual(job["if"], "failure()")
            self.assertEqual(job["uses"], "./.github/workflows/cancel-run.yml")
            self.assertEqual(job["permissions"], {"actions": "write"})
        called = workflow("cancel-run.yml")
        self.assertEqual(called["permissions"], {})
        [cancel] = called["jobs"].values()
        self.assertEqual(cancel["permissions"], {"actions": "write"})
        self.assertIn("head.repo.full_name == github.repository", cancel["if"])
        # No checkout or action runs pull request code beside the write token.
        self.assertEqual([step.get("uses") for step in cancel["steps"]], [None])
        self.assertEqual(cancel["steps"][0]["run"], 'gh run cancel "$RUN_ID" --repo "$REPO"')
        for name, job in jobs.items():
            if name not in cancels:
                self.assertNotEqual(job.get("permissions", {}).get("actions"), "write", name)


class DevelopmentEventsTest(unittest.TestCase):
    def test_triggers_cover_each_protected_branch(self) -> None:
        triggers = workflow("ci.yml")[True]
        self.assertEqual(triggers["push"], {"branches": ["main", "stage", "dev"]})
        self.assertEqual(triggers["pull_request"]["branches"], ["main", "stage", "dev"])
        self.assertIn("synchronize", triggers["pull_request"]["types"])
        self.assertNotIn("closed", triggers["pull_request"]["types"])
        self.assertIn("workflow_dispatch", triggers)
        self.assertNotIn("merge_group", triggers)
        self.assertIn("schedule", workflow("codeql.yml")[True])

    def test_closed_pr_cancels_only_its_unfinished_ci(self) -> None:
        config = workflow("cancel-closed-pr.yml")
        self.assertEqual(
            config[True],
            {"pull_request": {"types": ["closed"], "branches": ["main", "stage", "dev"]}},
        )
        self.assertEqual(config["permissions"], {})
        job = config["jobs"]["cancel"]
        self.assertEqual(job["permissions"], {"actions": "write"})
        self.assertIn("head.repo.full_name == github.repository", job["if"])
        self.assertEqual([step.get("uses") for step in job["steps"]], [None])
        step = job["steps"][0]
        self.assertIn("actions/workflows/ci.yml/runs", step["run"])
        self.assertIn('branch="$HEAD_BRANCH"', step["run"])
        self.assertIn("event=pull_request", step["run"])
        self.assertIn('head_sha="$HEAD_SHA"', step["run"])
        run = {
            "event": "pull_request",
            "head_sha": "a" * 40,
            "head_branch": "969-ci",
            "head_repository": {"full_name": "example/product"},
            "created_at": "2026-12-18T15:24:44Z",
            "pull_requests": [],
        }
        runs = [
            {**run, "id": 1, "status": "queued"},
            {**run, "id": 2, "status": "in_progress"},
            {**run, "id": 3, "status": "completed"},
            {**run, "id": 4, "status": "queued", "head_sha": "b" * 40},
            {**run, "id": 5, "status": "queued", "event": "push"},
            {**run, "id": 6, "status": "queued", "head_repository": {"full_name": "other/product"}},
            {**run, "id": 7, "status": "queued", "head_branch": "other-branch"},
            {**run, "id": 8, "status": "queued", "created_at": "2026-12-18T15:25:00Z"},
        ]
        cases = [
            ("queued", "0", "0", 0, ["1", "1 --force", "2", "2 --force"]),
            ("completed", "0", "1", 0, ["1", "2"]),
            ("queued", "1", "0", 1, []),
            ("queued", "0", "1", 1, ["1"]),
        ]
        for status, lookup_exit, cancel_exit, exit_code, cancelled in cases:
            with (
                self.subTest(status=status, lookup=lookup_exit, cancel=cancel_exit),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                # Separate API pages must both pass through the real jq filter.
                (root / "runs").write_text(
                    "\n".join(json.dumps({"workflow_runs": page}) for page in (runs[:1], runs[1:]))
                )
                (root / "gh").write_text(
                    "#!/bin/sh\n"
                    'case "$*" in\n'
                    '  *workflows/ci.yml/runs*) cat "$TEST_ROOT/runs"; exit "$LOOKUP_EXIT";;\n'
                    '  *--jq*) printf "%s\\n" "$RUN_STATUS";;\n'
                    '  *) printf "%s\\n" "$*" >> "$TEST_ROOT/cancelled"; exit "$CANCEL_EXIT";;\n'
                    "esac\n"
                )
                (root / "sleep").write_text("#!/bin/sh\nexit 0\n")
                for name in ("gh", "sleep"):
                    (root / name).chmod(0o700)
                result = subprocess.run(
                    ["bash", "-eo", "pipefail", "-c", step["run"]],
                    env={
                        **os.environ,
                        "PATH": f"{root}:{os.environ['PATH']}",
                        "TEST_ROOT": str(root),
                        "REPO": "example/product",
                        "HEAD_BRANCH": "969-ci",
                        "HEAD_SHA": "a" * 40,
                        "CLOSED_AT": "2026-12-18T15:24:51Z",
                        "RUN_STATUS": status,
                        "LOOKUP_EXIT": lookup_exit,
                        "CANCEL_EXIT": cancel_exit,
                    },
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, exit_code, result.stderr)
                calls = root / "cancelled"
                self.assertEqual(
                    calls.read_text().splitlines() if calls.exists() else [],
                    [f"run cancel {run} --repo example/product" for run in cancelled],
                )
        phase_e = workflow("ground-control-phase-e.yml")[True]["pull_request"]
        self.assertEqual(phase_e, {"types": ["closed"], "branches": ["main", "stage", "dev"]})


class ReleaseTest(unittest.TestCase):
    def test_the_root_module_has_plain_version_tags(self) -> None:
        config = json.loads((ROOT / "release-please-config.json").read_text())
        self.assertTrue(config["bump-minor-pre-major"])
        # Go finds the versions of a root module only in tags without a component.
        self.assertFalse(config["include-component-in-tag"])
        self.assertTrue(config["include-v-in-tag"])
        self.assertEqual(config["packages"], {".": {"component": "props"}})
        manifest = json.loads((ROOT / ".release-please-manifest.json").read_text())
        self.assertEqual(set(manifest), {"."})
        release = workflow("release-please.yml")
        self.assertEqual(release[True]["push"], {"branches": ["main"]})
        steps = release["jobs"]["release-please"]["steps"]
        self.assertEqual(steps[0]["with"]["target-branch"], "main")
        self.assertEqual(steps[1]["if"], "steps.release.outputs.releases_created == 'true'")


class WorkflowGateTest(unittest.TestCase):
    def test_called_jobs_request_only_the_permissions_of_the_caller(self) -> None:
        # GitHub does not start a run that breaks this rule.
        level = {"none": 0, "read": 1, "write": 2}
        prefix = "./.github/workflows/"
        for path in sorted((ROOT / ".github/workflows").glob("*.yml")):
            caller = workflow(path.name)
            for name, job in caller["jobs"].items():
                if not job.get("uses", "").startswith(prefix):
                    continue
                granted = job.get("permissions", caller.get("permissions", {}))
                called = workflow(job["uses"].removeprefix(prefix))
                for inner, target in called["jobs"].items():
                    requested = target.get("permissions", called.get("permissions", {}))
                    for scope, access in requested.items():
                        with self.subTest(caller=path.name, job=name, called=inner, scope=scope):
                            self.assertLessEqual(level[access], level[granted.get(scope, "none")])

    def test_codeql_full_scan_preserves_languages_in_the_real_inventory(self) -> None:
        script = workflow("codeql.yml")["jobs"]["languages"]["steps"][1]["run"]
        for branch, full in (("stage", "false"), ("dev", "true"), ("dev", "false")):
            with self.subTest(branch=branch, full=full), tempfile.NamedTemporaryFile() as output:
                subprocess.run(
                    ["bash", "-eo", "pipefail", "-c", script],
                    cwd=ROOT,
                    env={
                        **os.environ,
                        "GITHUB_OUTPUT": output.name,
                        "BASE": "unavailable",
                        "BASE_REF": branch,
                        "FULL": full,
                    },
                    check=True,
                    capture_output=True,
                )
                matrix = json.loads(Path(output.name).read_text().removeprefix("matrix="))
                self.assertEqual(
                    {item["language"] for item in matrix},
                    {"go", "python"},
                )

    def test_codeql_analyzes_only_changed_languages_on_a_pull_request_to_dev(self) -> None:
        script = workflow("codeql.yml")["jobs"]["languages"]["steps"][1]["run"]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def git(*arguments: str) -> str:
                identity = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid"]
                command = ["git", *identity, "-c", "commit.gpgsign=false", *arguments]
                return subprocess.check_output(command, cwd=root, text=True).strip()

            def languages(base: str, base_ref: str = "dev", full: str = "false") -> set[str]:
                output = root / ".git/output"
                output.write_text("")
                subprocess.run(
                    ["bash", "-eo", "pipefail", "-c", script],
                    cwd=root,
                    env={
                        **os.environ,
                        "GITHUB_OUTPUT": str(output),
                        "BASE": base,
                        "BASE_REF": base_ref,
                        "FULL": full,
                    },
                    check=True,
                    capture_output=True,
                )
                matrix = json.loads(output.read_text().removeprefix("matrix="))
                return {item["language"] for item in matrix}

            git("init", "-q")
            for name in ("a.go", "a.py"):
                (root / name).write_text("")
            git("add", "-A")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            every = {"go", "python"}
            for name, expected in (
                ("README.md", set()),
                ("b.py", {"python"}),
                ("é.py", {"python"}),
                ("go.mod", {"go"}),
                (".github/workflows/codeql.yml", every),
            ):
                with self.subTest(name=name):
                    git("checkout", "-q", "--detach", base)
                    (root / name).parent.mkdir(parents=True, exist_ok=True)
                    (root / name).write_text("changed")
                    git("add", "-A")
                    git("commit", "-qm", "change")
                    self.assertEqual(languages(base), expected)
                    self.assertEqual(languages(base, base_ref="stage"), every)
                    self.assertEqual(languages("", base_ref=""), every)
                    self.assertEqual(languages(base, full="true"), every)
                    self.assertEqual(languages("f" * 40), every)

    def run_gate(self, script: str, values: dict[str, str]) -> bool:
        with tempfile.NamedTemporaryFile() as output:
            result = subprocess.run(
                ["bash", "-e", "-c", script],
                env={**os.environ, **values, "GITHUB_OUTPUT": output.name},
                capture_output=True,
                check=False,
            )
        return result.returncode == 0

    def test_codeql_results(self) -> None:
        job = workflow("codeql.yml")["jobs"]["complete"]
        self.assertEqual(job["needs"], ["languages", "analyze"])
        self.assertEqual(job["if"], "always()")
        script = job["steps"][0]["run"]
        states = ["success", "failure", "cancelled", "skipped", ""]
        matrices = ["[]", '[{"language":"go","build-mode":"autobuild"}]', ""]
        for languages, analyze, matrix in itertools.product(states, states, matrices):
            with self.subTest(languages=languages, analyze=analyze, matrix=matrix):
                expected = (
                    languages == "success"
                    and bool(matrix)
                    and analyze == ("skipped" if matrix == "[]" else "success")
                )
                self.assertEqual(
                    self.run_gate(
                        script,
                        {
                            "LANGUAGES_RESULT": languages,
                            "ANALYZE_RESULT": analyze,
                            "MATRIX": matrix,
                        },
                    ),
                    expected,
                )

    def test_promotion_path(self) -> None:
        steps = workflow("ci.yml")["jobs"]["scope"]["steps"]
        self.assertEqual(steps[0]["name"], "Check the promotion path")
        release = "release-please--branches--main--components--props"
        heads = ("feature", "dev", "stage", "main", "release-please--branches--main", release)
        allowed = {
            *(("dev", head) for head in heads),
            ("stage", "dev"),
            ("main", "stage"),
            ("main", release),
        }
        for base, head, same in itertools.product(("dev", "stage", "main"), heads, (True, False)):
            values = {
                "BASE_REF": base,
                "HEAD_REF": head,
                "SAME_REPOSITORY": str(same).lower(),
                "TITLE": "chore: promote",
            }
            with self.subTest(base=base, head=head, same=same):
                self.assertEqual(
                    self.run_gate(steps[0]["run"], values),
                    (base, head) in allowed and (same or base == "dev"),
                )

    def test_a_promotion_title_cannot_change_a_version(self) -> None:
        step = workflow("pr-title.yml")["jobs"]["lint-title"]["steps"][0]
        for base, head in (("stage", "dev"), ("main", "stage")):
            for title, passes in (
                ("chore: promote dev to stage", True),
                ("feat: promote dev to stage", False),
                ("chore!: promote dev to stage", False),
                ("fix(props): promote", False),
            ):
                values = {"BASE_REF": base, "HEAD_REF": head, "SAME_REPOSITORY": "true"}
                with self.subTest(base=base, title=title):
                    self.assertEqual(self.run_gate(step["run"], {**values, "TITLE": title}), passes)

    def test_validate_reads_every_lane_and_required_job(self) -> None:
        jobs = workflow("ci.yml")["jobs"]
        job = jobs["validate"]
        self.assertEqual(set(job["needs"]), {*ci.REQUIRED, *ci.LANES})
        self.assertEqual(job["if"], "always() && needs.scope.result != 'skipped'")
        # A manual run cannot report the required check name.
        self.assertIn("'workflow_dispatch' && 'Manual validation'", job["name"])
        for lane in ci.LANES:
            self.assertIn(f"needs.scope.outputs.{lane} == 'true'", jobs[lane]["if"])
            self.assertIn(lane, jobs["scope"]["outputs"])
        self.assertTrue(job["steps"][-1]["run"].endswith("-m scripts.ci verify"))

    def test_sonarcloud_selects_pinned_dependency_runtimes(self) -> None:
        steps = workflow("ci.yml")["jobs"]["sonarcloud"]["steps"]
        setup = next(step for step in steps if step.get("uses") == "./.github/actions/setup")
        self.assertTrue({"go", "uv"}.issubset(setup["with"]["tools"].split()))
        runtimes = next(step for step in steps if "Select pinned runtimes" in step.get("name", ""))
        self.assertIn('"$(mise where go)" >> "$GITHUB_PATH"', runtimes["run"])
        self.assertIn('"$GITHUB_WORKSPACE" >> "$GITHUB_PATH"', runtimes["run"])
        self.assertIn("%s/.venv/bin", runtimes["run"])
        scan = next(
            step for step in steps if "SonarSource/sonarqube-scan-action@" in step.get("uses", "")
        )
        self.assertLess(steps.index(setup), steps.index(runtimes))
        self.assertLess(steps.index(runtimes), steps.index(scan))

    def test_early_gate_rejects_failed_checks_without_serializing_qualification(self) -> None:
        jobs = workflow("ci.yml")["jobs"]
        early = jobs["early"]
        self.assertEqual(early["if"], "always() && needs.scope.result != 'skipped'")
        self.assertEqual(set(early["needs"]), {"scope", "checks"})
        for scope, checks in itertools.product(
            ("success", "failure", "cancelled", "skipped", ""), repeat=2
        ):
            self.assertEqual(
                self.run_gate(
                    early["steps"][0]["run"],
                    {
                        "SCOPE_RESULT": scope,
                        "CHECKS_RESULT": checks,
                    },
                ),
                scope == checks == "success",
            )
        self.assertEqual(jobs["codeql"]["needs"], ["early"])
        for name in ci.LANES:
            self.assertIn("early", jobs[name]["needs"])

    def test_metadata_events_do_not_restart_or_replace_required_code_checks(self) -> None:
        config = workflow("ci.yml")
        self.assertIn("edited", config[True]["pull_request"]["types"])
        self.assertNotIn("lint-title", config["jobs"])
        label_guard = "github.event_name != 'pull_request' || ((github.event.action != 'edited' || github.event.changes.base) && ((github.event.action != 'labeled' && github.event.action != 'unlabeled') || github.event.label.name == 'ci:full'))"
        self.assertIn(label_guard, config["jobs"]["scope"]["if"])
        self.assertIn("'-metadata'", config["concurrency"]["group"])
        self.assertIn(
            "github.event.action == 'edited' && !github.event.changes.base",
            config["concurrency"]["group"],
        )
        self.assertIn("github.event.label.name != 'ci:full'", config["concurrency"]["group"])
        gate = config["jobs"]["validate"]
        self.assertEqual(gate["if"], "always() && needs.scope.result != 'skipped'")
        self.assertIn("'Ignored metadata change'", gate["name"])
        analysis = config["jobs"]["sonarcloud"]["name"]
        self.assertIn("'Ignored metadata analysis'", analysis)
        self.assertTrue(analysis.endswith("|| 'SonarCloud' }}"))
        title = workflow("pr-title.yml")
        self.assertEqual(
            title[True]["pull_request"]["types"],
            ["opened", "edited", "synchronize", "reopened", "labeled", "unlabeled"],
        )
        self.assertEqual(title["jobs"]["lint-title"]["name"], "Lint PR title")
        self.assertNotIn("needs", title["jobs"]["lint-title"])
        self.assertNotEqual(title["concurrency"]["group"], config["concurrency"]["group"])

    def test_documentation_publishing_filters_its_build_inputs(self) -> None:
        trigger = workflow("docs.yml")[True]["push"]
        self.assertEqual(trigger["branches"], ["dev"])
        self.assertEqual(
            set(trigger["paths"]),
            {
                "docs/**",
                "architecture/designs/**",
                "mkdocs.yml",
                "scripts/docs_hooks.py",
                ".github/workflows/docs.yml",
                ".github/actions/setup/**",
                "Makefile",
                "pyproject.toml",
                "uv.lock",
                "mise.toml",
                "mise.lock",
                ".python-version",
            },
        )

    def test_reusable_and_scheduled(self) -> None:
        config = workflow("codeql.yml")
        triggers = config[True]  # PyYAML uses YAML 1.1, where "on" is a boolean.
        self.assertEqual(triggers["schedule"], [{"cron": "23 4 * * 1"}])
        self.assertEqual(
            triggers["workflow_call"]["outputs"]["result"]["value"],
            "${{ jobs.complete.outputs.result }}",
        )
        complete = config["jobs"]["complete"]
        self.assertEqual(complete["outputs"]["result"], "${{ steps.verify.outputs.result }}")
        self.assertIn('echo "result=success"', complete["steps"][0]["run"])
        self.assertEqual(
            config["jobs"]["analyze"]["strategy"],
            {
                "fail-fast": False,
                "matrix": {"include": "${{ fromJSON(needs.languages.outputs.matrix) }}"},
            },
        )

    def test_sonarcloud_requires_the_coverage_of_each_selected_test_lane(self) -> None:
        jobs = workflow("ci.yml")["jobs"]
        sonar = jobs["sonarcloud"]
        properties = dict(
            line.split("=", 1)
            for line in (ROOT / "sonar-project.properties").read_text().splitlines()
        )
        self.assertEqual(properties["sonar.qualitygate.wait"], "true")
        self.assertNotIn("continue-on-error", json.dumps(jobs))
        reports: dict[str, list[str]] = {"python": [], "go": []}
        for lane, language in (("python", "python"), ("go", "go"), ("go_long", "go")):
            with self.subTest(lane=lane):
                self.assertIn(lane, sonar["needs"])
                # A failed test job gives no coverage, so the analysis does not start.
                self.assertIn(
                    f"(needs.{lane}.result == 'success' || needs.scope.outputs.{lane} == 'false')",
                    sonar["if"],
                )
                upload = jobs[lane]["steps"][-1]["with"]
                self.assertEqual(upload["if-no-files-found"], "error")
                download = next(
                    step
                    for step in sonar["steps"]
                    if step.get("with", {}).get("name") == upload["name"]
                )
                self.assertEqual(download["if"], f"needs.{lane}.result == 'success'")
                reports[language].append(upload["path"])
        for language, paths in reports.items():
            self.assertEqual(properties[f"sonar.{language}.coverage.reportPaths"].split(","), paths)

    def test_go_tests_read_the_git_lfs_test_data(self) -> None:
        jobs = workflow("ci.yml")["jobs"]
        for lane in ("go", "go_race", "go_long", "platforms"):
            self.assertIs(jobs[lane]["steps"][0]["with"]["lfs"], True, lane)


if __name__ == "__main__":
    unittest.main()

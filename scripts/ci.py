"""Select CI lanes from the changed paths and reject incomplete aggregate results.

Each lane in LANES has a job with the same name in ci.yml.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REVISION = re.compile(r"[0-9a-f]{40}")
# The Go lanes run for the module, its test data and the tools that build it.
GO = re.compile(
    r"^(?!tools/).*\.go$|^(parser|test)/|^(go\.(mod|sum)|\.gitattributes)$"
    r"|^(Makefile|mise\.(toml|lock)|\.python-version|pyproject\.toml|uv\.lock)$"
    r"|^\.github/(workflows/ci\.yml|actions/setup/)"
)
# A changed path selects each lane whose pattern matches it.
LANES = {
    "python": re.compile(
        r"^(scripts|styles|tests|\.github/(workflows|actions))/"
        r"|^\.github/(branch-rules|blue-oak-list|license-exceptions)\.json$"
        r"|^(Makefile|mkdocs\.yml|pyproject\.toml|uv\.lock|mise\.toml|mise\.lock|\.python-version)$"
        r"|^(\.vale\.ini|release-please-config\.json|sonar-project\.properties)$"
        r"|^tools/(bin/trivy$|trivy/)"
    ),
    "go": GO,
    "go_race": GO,
    "go_long": GO,
    "platforms": GO,
    "licenses": re.compile(
        r"(^|/)(Cargo\.(toml|lock)|go\.(mod|sum)|package(-lock)?\.json|pnpm-lock\.yaml"
        r"|pyproject\.toml|uv\.lock|[^/]*requirements[^/]*\.(txt|lock|in))$"
        r"|^\.github/(blue-oak-list|license-exceptions)\.json$"
        r"|^scripts/(check_licenses|strict_files)\.py$"
        r"|^tools/(bin/trivy|trivy/security-acceptance\.json)$"
    ),
}
# A match with only these lanes does not identify the owner of a path.
SHARED_LANES = frozenset({"licenses"})
# The repository checks job or a shared lane covers these paths, so they need no other lane.
CHECKED = re.compile(
    r"\.md$|^docs/assets/|^doc/logos/|^tools/grndctl/|^(LICENSE|NOTICES|\.gitignore|\.gitleaks\.toml|\.mcp\.json\.example"
    r"|\.release-please-manifest\.json|\.ground-control\.yaml|\.pre-commit-config\.yaml"
    r"|\.github/dependabot\.yml)$"
)
# These lanes run on stage/main, with ci:full, or outside selective dev events.
# They hold the long Go tests and the tests on macOS and Windows.
PROMOTION_ONLY = frozenset({"go_long", "platforms"})
PROMOTION_BRANCHES = frozenset({"stage", "main"})
# These jobs always run.
REQUIRED = ("scope", "checks", "early", "codeql", "sonarcloud")


def broad() -> dict[str, bool]:
    """Uncertain impact selects every lane."""
    return dict.fromkeys(LANES, True)


def every_lane(reason: str) -> dict[str, str]:
    """Give one reason for the complete set of lanes."""
    return dict.fromkeys(LANES, reason)


def path_reasons(paths: list[str]) -> dict[str, str]:
    """Name the first path that selects each lane. A path without an owner selects every lane."""
    reasons: dict[str, str] = {}
    for name in paths:
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or any(ord(char) < 32 for char in name):
            return every_lane(f"invalid path {name!r}")
        matched = [lane for lane, pattern in LANES.items() if pattern.search(name)]
        if not set(matched) - SHARED_LANES and not CHECKED.search(name):
            return every_lane(f"no lane owns {name!r}")
        for lane in matched:
            reasons.setdefault(lane, f"changed {name!r}")
    return reasons


def select_paths(paths: list[str]) -> dict[str, bool]:
    """Select the lanes of known paths."""
    reasons = path_reasons(paths)
    return {lane: lane in reasons for lane in LANES}


def changed_paths(base: str, head: str) -> list[str] | None:
    """Read both sides of renames and deletions as NUL-delimited Git data."""
    if not REVISION.fullmatch(base) or not REVISION.fullmatch(head):
        return None
    try:
        output = subprocess.check_output(
            ["git", "diff", "--no-renames", "--name-only", "-z", f"{base}...{head}", "--"],
            cwd=ROOT,
            stderr=subprocess.DEVNULL,
        )
        return [name.decode("utf-8") for name in output.split(b"\0") if name]
    except (subprocess.CalledProcessError, UnicodeError):
        return None


def plan_reasons(event: str, base_ref: str, base: str, head: str, *, full: bool) -> dict[str, str]:
    """Select affected lanes for dev pull requests and pushes; keep promotions complete."""
    if base_ref in PROMOTION_BRANCHES:
        return every_lane(f"promotion to {base_ref}")
    if event not in {"pull_request", "push"} or base_ref != "dev":
        return every_lane("not a selective dev event")
    if full:
        return every_lane("ci:full label")
    paths = changed_paths(base, head)
    reasons = every_lane("no comparison with the base") if paths is None else path_reasons(paths)
    return {lane: reason for lane, reason in reasons.items() if lane not in PROMOTION_ONLY}


def build_plan(event: str, base_ref: str, base: str, head: str, *, full: bool) -> dict[str, bool]:
    """Mark each lane that has a reason to run."""
    reasons = plan_reasons(event, base_ref, base, head, full=full)
    return {lane: lane in reasons for lane in LANES}


def verify_results(plan: Any, needs: Any) -> bool:
    """Only a deliberately unselected job may report skipped."""
    if not isinstance(plan, dict) or set(plan) != set(LANES) or not isinstance(needs, dict):
        return False
    if any(type(value) is not bool for value in plan.values()):
        return False
    required = {**dict.fromkeys(REQUIRED, True), **plan}
    if set(needs) != set(required):
        return False
    for name, selected in required.items():
        item = needs[name]
        if not isinstance(item, dict) or item.get("result") != (
            "success" if selected else "skipped"
        ):
            return False
    outputs = needs["codeql"].get("outputs")
    return isinstance(outputs, dict) and outputs.get("result") == "success"


def main() -> int:
    """Expose the planning and verification commands to Actions."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "verify"))
    command = parser.parse_args().command
    env = os.environ
    if command == "verify":
        try:
            passed = verify_results(json.loads(env["CI_PLAN"]), json.loads(env["CI_NEEDS"]))
        except (KeyError, ValueError):
            passed = False
        if not passed:
            print("Selected CI gates did not complete successfully.", file=sys.stderr)
        return 0 if passed else 1
    reasons = plan_reasons(
        env.get("GITHUB_EVENT_NAME", ""),
        env.get("CI_BASE_REF", ""),
        env.get("CI_BASE", ""),
        env.get("GITHUB_SHA", ""),
        full=env.get("CI_FULL") == "true",
    )
    plan = {lane: lane in reasons for lane in LANES}
    for lane in LANES:
        print(f"{lane}: {reasons.get(lane, 'not selected')}", file=sys.stderr)
    rendered = json.dumps(plan, separators=(",", ":"))
    print(rendered)
    if output := env.get("GITHUB_OUTPUT"):
        with Path(output).open("a") as stream:
            stream.write(f"plan={rendered}\n")
            for name, enabled in plan.items():
                stream.write(f"{name}={str(enabled).lower()}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

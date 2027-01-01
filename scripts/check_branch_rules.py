"""Check the declared branch rules against the workflows and the live GitHub rules.

The declaration in .github/branch-rules.json states the required checks, their producer
jobs, strict checks, the force-push block and any limit on the merge methods of each
protected branch.
The workflow check reads only repository files. The live check reads the active rules of
each branch through the GitHub CLI, which takes its token from the environment.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
DECLARATION = ROOT / ".github/branch-rules.json"
WORKFLOWS = ROOT / ".github/workflows"
BRANCH_KEYS = {"strict", "non_fast_forward", "checks"}
CHECK_KEYS = {"context", "workflow", "job"}
MERGE_METHODS = {"merge", "squash", "rebase"}

Fetch = Callable[[str], Any]


def load(path: Path) -> dict[str, Any]:
    return parse_declaration(path.read_text())


def check_declared_checks(name: str, checks: Any) -> None:
    if not isinstance(checks, list) or not checks:
        raise ValueError(f"Branch {name} has no required checks.")
    for check in checks:
        if not isinstance(check, dict) or set(check) != CHECK_KEYS:
            raise ValueError(f"Branch {name} has an invalid check.")
        if not all(isinstance(value, str) and value for value in check.values()):
            raise ValueError(f"Branch {name} has an invalid check value.")
    if len({check["context"] for check in checks}) != len(checks):
        raise ValueError(f"Branch {name} repeats a required check.")


def check_declared_branch(name: str, branch: Any) -> None:
    if not isinstance(branch, dict) or set(branch) - {"merge_methods"} != BRANCH_KEYS:
        raise ValueError(f"Branch {name} has invalid keys.")
    if type(branch["strict"]) is not bool or type(branch["non_fast_forward"]) is not bool:
        raise ValueError(f"Branch {name} has an invalid flag.")
    methods = branch.get("merge_methods", ["merge"])
    if not isinstance(methods, list) or not methods or not set(methods) <= MERGE_METHODS:
        raise ValueError(f"Branch {name} has invalid merge methods.")
    check_declared_checks(name, branch["checks"])


def parse_declaration(source: str) -> dict[str, Any]:
    """Accept only the closed declaration shape, so a typo cannot disable a rule."""
    data = json.loads(source)
    if not isinstance(data, dict) or set(data) != {"app_id", "branches"}:
        raise ValueError("The declaration needs exactly app_id and branches.")
    if type(data["app_id"]) is not int or not isinstance(data["branches"], dict):
        raise ValueError("The declaration has an invalid app_id or branches value.")
    for name, branch in data["branches"].items():
        check_declared_branch(name, branch)
    return data


def load_base_declaration(sha: str) -> dict[str, Any] | None:
    """Read the target branch declaration. Return None if that commit has no declaration."""
    if re.fullmatch(r"[0-9a-f]{40}", sha) is None:
        raise ValueError("The target branch commit must be a full Git SHA.")
    path = DECLARATION.relative_to(ROOT).as_posix()

    def git(*arguments: str) -> str:
        result = subprocess.run(
            ["git", *arguments], cwd=ROOT, capture_output=True, text=True, check=False
        )
        if result.returncode:
            raise ValueError("Cannot read the branch rules at the target branch commit.")
        return result.stdout

    if not git("ls-tree", "--name-only", sha, "--", path).strip():
        return None
    return parse_declaration(git("show", f"{sha}:{path}"))


def reports(job_id: str, job: dict[str, Any], context: str) -> bool:
    """The context is the job name, or the fallback name of a dispatch-only expression."""
    name = job.get("name", job_id)
    return name == context or (
        isinstance(name, str)
        and name.startswith("${{ github.event_name == 'workflow_dispatch' && '")
        and name.endswith(f"|| '{context}' }}}}")
    )


def runs_on_pull_request(triggers: dict[Any, Any], branch: str) -> bool:
    if "pull_request" not in triggers:
        return False
    settings = triggers["pull_request"] or {}
    return "branches" not in settings or branch in settings["branches"]


def check_errors(name: str, check: dict[str, str], workflows: Path) -> list[str]:
    """Return the errors of one required check of one branch."""
    path = workflows / check["workflow"]
    if not path.is_file():
        return [f"{name}: {check['workflow']} is missing."]
    errors = []
    data = yaml.safe_load(path.read_text())
    # PyYAML reads the unquoted key "on" as the boolean True.
    triggers = data.get(True) or {}
    if not runs_on_pull_request(triggers, name):
        errors.append(f"{name}: {check['workflow']} does not run on pull_request for {name}.")
    job = (data.get("jobs") or {}).get(check["job"])
    if not isinstance(job, dict):
        return [*errors, f"{name}: {check['workflow']} has no job {check['job']}."]
    source = f"{name}: job {check['job']} in {check['workflow']}"
    if not reports(check["job"], job, check["context"]):
        errors.append(f"{source} does not report {check['context']}.")
    if job.get("continue-on-error"):
        errors.append(f"{source} can fail without failing.")
    return errors


def workflow_errors(rules: dict[str, Any], workflows: Path) -> list[str]:
    """Each required check needs a real job that runs on every event the branch gates."""
    return [
        error
        for name, branch in rules["branches"].items()
        for check in branch["checks"]
        for error in check_errors(name, check, workflows)
    ]


def merge_method_errors(name: str, branch: dict[str, Any], active: Any) -> list[str]:
    """Compare the merge methods that every active rule permits with a declared limit."""
    if "merge_methods" not in branch:
        return []
    permitted = set(MERGE_METHODS)
    for rule in active:
        if rule["type"] == "pull_request":
            permitted &= set((rule.get("parameters") or {}).get("allowed_merge_methods", permitted))
    if permitted == set(branch["merge_methods"]):
        return []
    return [
        f"{name}: the merge methods are {sorted(permitted)}, "
        f"but the declaration says {sorted(branch['merge_methods'])}."
    ]


def well_formed(rule: Any) -> bool:
    """Report whether a rule has the fields that the comparison reads."""
    if not isinstance(rule, dict) or not isinstance(rule.get("type"), str):
        return False
    if rule["type"] != "required_status_checks":
        return True
    parameters = rule.get("parameters")
    checks = parameters.get("required_status_checks") if isinstance(parameters, dict) else None
    return isinstance(checks, list) and all(
        isinstance(check, dict) and isinstance(check.get("context"), str) for check in checks
    )


def context_errors(
    name: str, declared: list[str], app_id: int, settings: list[dict[str, Any]]
) -> list[str]:
    """Compare the live required checks and their apps with the declared checks."""
    contexts: dict[str, set[Any]] = {}
    for parameters in settings:
        for check in parameters["required_status_checks"]:
            contexts.setdefault(check["context"], set()).add(check.get("integration_id"))
    return [
        *(f"{name}: required check {c} is missing." for c in declared if c not in contexts),
        *(f"{name}: required check {c} is not declared." for c in contexts if c not in declared),
        *(
            f"{name}: required check {c} is not bound to app {app_id}."
            for c, apps in contexts.items()
            if apps != {app_id}
        ),
    ]


def branch_live_errors(
    name: str,
    branch: dict[str, Any],
    app_id: int,
    active: Any,
) -> list[str]:
    if not isinstance(active, list) or not all(well_formed(rule) for rule in active):
        return [f"{name}: GitHub returned malformed rules."]
    types = {rule["type"] for rule in active}
    settings = [rule["parameters"] for rule in active if rule["type"] == "required_status_checks"]
    errors = context_errors(
        name, [check["context"] for check in branch["checks"]], app_id, settings
    )
    strict = any(
        parameters.get("strict_required_status_checks_policy") is True for parameters in settings
    )
    if strict != branch["strict"]:
        errors.append(
            f"{name}: strict checks are {strict}, but the declaration says {branch['strict']}."
        )
    if "merge_queue" in types:
        errors.append(f"{name}: this repository uses no merge queue.")
    blocked = "non_fast_forward" in types
    if blocked != branch["non_fast_forward"]:
        errors.append(
            f"{name}: the force-push block is {blocked}, "
            f"but the declaration says {branch['non_fast_forward']}."
        )
    return errors + merge_method_errors(name, branch, active)


def live_errors(rules: dict[str, Any], fetch: Fetch) -> list[str]:
    """Compare the active rules of each branch, from every ruleset, with the declaration."""
    errors = []
    for name, branch in rules["branches"].items():
        errors += branch_live_errors(name, branch, rules["app_id"], fetch(name))
    return errors


def github_rules(repo: str) -> Fetch:
    """Read every page of the active rules; an API failure stops the check."""

    def fetch(branch: str) -> Any:
        path = f"repos/{repo}/rules/branches/{branch}?per_page=100"
        result = subprocess.run(
            ["gh", "api", "--paginate", "--slurp", path],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(f"{branch}: the GitHub rules API request failed.")
        try:
            pages = json.loads(result.stdout)
        except ValueError:
            return None
        if not isinstance(pages, list) or not all(isinstance(page, list) for page in pages):
            return None
        return [rule for page in pages for rule in page]

    return fetch


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="also compare the live GitHub rules")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    args = parser.parse_args()
    if args.live and not args.repo:
        parser.error("--live needs --repo or GITHUB_REPOSITORY.")
    try:
        rules = load(DECLARATION)
    except (OSError, ValueError) as invalid:
        print(f"The branch rules declaration is invalid: {invalid}", file=sys.stderr)
        return 1
    errors = workflow_errors(rules, WORKFLOWS)
    if args.live:
        try:
            base_sha = os.environ.get("BRANCH_RULES_BASE_SHA")
            expected = (load_base_declaration(base_sha) if base_sha else None) or rules
            errors += live_errors(expected, github_rules(args.repo))
        except (OSError, RuntimeError, ValueError) as failure:
            errors.append(str(failure))
    for message in errors:
        print(message, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

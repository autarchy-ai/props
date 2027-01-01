"""Check repository dependencies against the pinned Blue Oak Council license allowlist.

Covers tracked Go modules, Cargo projects, JavaScript lockfiles, and Python lockfiles and requirement
sets using .github/blue-oak-list.json and reviewed .github/license-exceptions.json.
Missing licenses, unlisted grants, malformed SPDX expressions, legacy non-SPDX metadata,
incomplete inventories, guard violations, and scanner errors all fail closed.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.metadata
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

import yaml
from license_expression import AND, OR, ExpressionError, get_spdx_licensing

from scripts import strict_files

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / ".github/blue-oak-list.json"
EXCEPTIONS_PATH = ROOT / ".github/license-exceptions.json"
POLICY_SHA256 = "297781e229eb912a48ace40e4643cda6b3f683ac0e3124fa998d35891e63f1c4"
MAX_POLICY_BYTES = 1024 * 1024
MAX_LOCK_BYTES = 16 * 1024 * 1024
SUBPROCESS_TIMEOUT = 180
HTTP_TIMEOUT = 20
SCANNER_ROOT = "tools/trivy"
ECOSYSTEMS = ("go", "js", "python", "cargo")

REQ_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9.+!_-]+)")
SAFE_REQ_DIRECTIVES = frozenset({"--only-binary", "--no-binary", "--require-hashes"})
SOURCE_OPTIONS = (" --index-url", " --extra-index-url", " --find-links")
PYPI_REGISTRY = "https://pypi.org/simple"
MISSING_LOCKFILE = "incomplete_inventory:missing_lockfile"
NON_PYPI_SOURCE = "guard_violation:non_pypi_source"
UNSUPPORTED_DIRECTIVE = "guard_violation:unsupported_directive"
UV_LOCK = "uv.lock"
MANIFEST_LOCKS = {
    "Cargo.toml": ("cargo", ("Cargo.lock",)),
    "package.json": ("js", ("pnpm-lock.yaml", "package-lock.json")),
    "pyproject.toml": ("python", (UV_LOCK,)),
}
UNKNOWN_TOKENS = frozenset({"", "UNKNOWN", "NOASSERTION", "NONE"})
SPDX_LICENSING: Any = get_spdx_licensing()  # type: ignore[no-untyped-call]

TOOLS_ONLY_LICENSES = frozenset({"GPL-3.0-only", "GPL-3.0-or-later", "OFL-1.1"})
TOOLS_ONLY_GO_ROOTS = frozenset({"tools"})
FORBIDDEN_PYTHON_IMPORTS = frozenset({"barman", "docutils", "orjson", "psycopg2", "psycopg"})
ALLOWED_ANSIBLE_IMPORT = "ansible.module_utils.basic"
PYPI_ONLY_PYTHON_PACKAGES = frozenset({"certifi", "pathspec"})


@dataclass(frozen=True)
class Finding:
    """One failing license check or IP-guard observation."""

    ecosystem: str
    root: str
    package: str
    version: str
    license: str
    reason: str


@dataclass(frozen=True)
class Exceptions:
    """Reviewed SPDX overrides and exact scoped exceptions."""

    overrides: dict[tuple[str, str, str], str]
    scoped: frozenset[tuple[str, str, str, str, str]]
    wildcard: frozenset[tuple[str, str, str, str]]
    tools_only_go_packages: frozenset[str]
    mpl_go_packages: frozenset[str]


def normalize_python_name(name: str) -> str:
    """Normalize a Python distribution name per PEP 503."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _rating_ids(rating: Any) -> list[str]:
    """Return the SPDX IDs of one rating of the allowlist."""
    if not isinstance(rating, dict) or not isinstance(rating.get("licenses"), list):
        raise ValueError("policy_rating_invalid")
    ids: list[str] = []
    for entry in rating["licenses"]:
        if not isinstance(entry, dict):
            raise ValueError("policy_entry_invalid")
        lic_id = entry.get("id")
        if not isinstance(lic_id, str) or not lic_id.strip():
            raise ValueError("policy_id_invalid")
        ids.append(lic_id)
    return ids


def load_allowlist(path: Path, *, expected_sha256: str | None = None) -> frozenset[str]:
    """Load all SPDX IDs from the pinned Blue Oak Council JSON allowlist."""
    raw = strict_files.read_regular(path, MAX_POLICY_BYTES)
    digest = hashlib.sha256(raw).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256:
        raise ValueError(f"policy_digest_mismatch:{digest}")
    data = strict_files.read_json(path, max_bytes=MAX_POLICY_BYTES)
    if not isinstance(data, dict) or not isinstance(data.get("ratings"), list):
        raise ValueError("policy_schema_invalid")
    allowed: set[str] = set()
    for rating in data["ratings"]:
        for lic_id in _rating_ids(rating):
            if lic_id in allowed:
                raise ValueError(f"policy_duplicate_id:{lic_id}")
            allowed.add(lic_id)
    if not allowed:
        raise ValueError("policy_empty")
    return frozenset(allowed)


def _load_overrides(entries: list[dict[str, Any]]) -> dict[tuple[str, str, str], str]:
    overrides: dict[tuple[str, str, str], str] = {}
    for entry in entries:
        key = (str(entry["ecosystem"]), str(entry["package"]), str(entry["version"]))
        if key in overrides:
            raise ValueError(f"exceptions_duplicate_override:{key}")
        overrides[key] = str(entry["spdx"])
    return overrides


def load_exceptions(path: Path | None) -> Exceptions:
    """Load reviewed SPDX overrides and exact scoped exceptions."""
    if path is None or not path.exists():
        return Exceptions({}, frozenset(), frozenset(), frozenset(), frozenset())
    data = strict_files.read_json(path, max_bytes=MAX_POLICY_BYTES)
    if not isinstance(data, dict) or data.get("schema") != "autarchy.license-exceptions/v1":
        raise ValueError("exceptions_schema_invalid")
    overrides = _load_overrides(data.get("verified_spdx_overrides") or [])
    entries = [
        (str(root), *(str(entry[key]) for key in ("ecosystem", "package", "version", "license")))
        for entry in data.get("scoped_exceptions") or []
        for root in entry["roots"]
    ]
    go_licenses = {
        (str(entry["package"]), str(entry["license"]))
        for entry in data.get("scoped_exceptions") or []
        if str(entry["ecosystem"]) == "go"
    }
    return Exceptions(
        overrides=overrides,
        scoped=frozenset(
            (eco, root, pkg, ver, lic) for root, eco, pkg, ver, lic in entries if root != "*"
        ),
        wildcard=frozenset(
            (eco, pkg, ver, lic) for root, eco, pkg, ver, lic in entries if root == "*"
        ),
        tools_only_go_packages=frozenset(
            pkg for pkg, lic in go_licenses if lic in TOOLS_ONLY_LICENSES
        ),
        mpl_go_packages=frozenset(pkg for pkg, lic in go_licenses if lic == "MPL-2.0"),
    )


def _is_excepted(exceptions: Exceptions, eco: str, root: str, pkg: str, ver: str, lic: str) -> bool:
    return (eco, root, pkg, ver, lic) in exceptions.scoped or (
        eco,
        pkg,
        ver,
        lic,
    ) in exceptions.wildcard


def _eval_node(node: Any, allowed: frozenset[str]) -> tuple[bool, list[str]]:
    if isinstance(node, AND):
        selected: list[str] = []
        accepted = True
        for arg in node.args:
            ok, detail = _eval_node(arg, allowed)
            accepted = accepted and ok
            selected.extend(detail)
        return accepted, selected
    if isinstance(node, OR):
        alternatives: list[str] = []
        for arg in node.args:
            ok, detail = _eval_node(arg, allowed)
            if ok:
                return True, detail
            alternatives.extend(detail)
        return False, alternatives
    symbol = str(node)
    if symbol in allowed:
        return True, [symbol]
    return False, [symbol]


def evaluate_spdx(expression: str, allowed: frozenset[str]) -> tuple[bool, str]:
    """Strictly parse and evaluate an SPDX expression against the allowlist.

    AND requires every operand allowed. OR allows any approved operand.
    WITH requires the exact exception-bearing expression in the allowlist.
    """
    cleaned = expression.strip()
    if cleaned.upper() in UNKNOWN_TOKENS:
        return False, "missing"
    try:
        parsed = SPDX_LICENSING.parse(cleaned, validate=True, strict=True)
    except ExpressionError:
        return False, "invalid_expression"
    if parsed is None:
        return False, "missing"
    ok, _ = _eval_node(parsed, allowed)
    return (True, "ok") if ok else (False, "unlisted")


def license_decision(
    ecosystem: str,
    root: str,
    package: str,
    version: str,
    expression: str,
    allowed: frozenset[str],
    exceptions: Exceptions | None,
    decisions: list[dict[str, Any]] | None,
) -> tuple[bool, str]:
    """Keep the chosen grant and exact exception alongside both allowed and denied inputs."""
    ok, reason = evaluate_spdx(expression, allowed)
    selected = ""
    basis = reason
    if ok:
        _, terms = _eval_node(SPDX_LICENSING.parse(expression, validate=True, strict=True), allowed)
        selected, basis = " AND ".join(dict.fromkeys(terms)), "allowlist"
    elif exceptions is not None and _is_excepted(
        exceptions, ecosystem, root, package, version, expression
    ):
        ok, selected, basis = True, expression, "scoped_exception"
    if decisions is not None:
        decisions.append(
            {
                "ecosystem": ecosystem,
                "root": root,
                "package": package,
                "version": version,
                "license": expression,
                "selected_grant": selected,
                "basis": basis,
                "decision": "approved" if ok else "rejected",
            }
        )
    return ok, reason


def license_findings(
    ecosystem: str,
    root: str,
    package: str,
    version: str,
    expression: str,
    allowed: frozenset[str],
    exceptions: Exceptions | None,
    decisions: list[dict[str, Any]] | None,
) -> list[Finding]:
    """Record the decision for one license. Return a finding if the license is not approved."""
    ok, reason = license_decision(
        ecosystem, root, package, version, expression, allowed, exceptions, decisions
    )
    return [] if ok else [Finding(ecosystem, root, package, version, expression, reason)]


def tracked_files(root: Path, *patterns: str) -> list[str]:
    """List repository-tracked files matching git pathspec patterns."""
    out = subprocess.check_output(
        ["git", "ls-files", "-z", "--", *patterns],
        cwd=root,
        stderr=subprocess.PIPE,
        timeout=SUBPROCESS_TIMEOUT,
    )
    return sorted(name.decode("utf-8") for name in out.split(b"\0") if name)


def discover_go_modules(root: Path) -> list[str]:
    return tracked_files(root, ":(glob)**/go.mod")


def discover_js_projects(root: Path) -> tuple[list[str], list[str]]:
    return (
        tracked_files(root, ":(glob)**/pnpm-lock.yaml"),
        tracked_files(root, ":(glob)**/package-lock.json"),
    )


def discover_python_sources(root: Path) -> list[str]:
    all_files = tracked_files(
        root,
        ":(glob)**/uv.lock",
        ":(glob)**/*requirements*.txt",
        ":(glob)**/*requirements*.lock",
    )
    file_set = set(all_files)
    # Skip unpinned requirements.txt input files when a sibling requirements.lock exists.
    return [
        f
        for f in all_files
        if not (f.endswith(".txt") and f.removesuffix(".txt") + ".lock" in file_set)
    ]


def _accepted_locks(path: str) -> tuple[str, tuple[str, ...]] | None:
    """Return the ecosystem of a manifest and the lockfiles that can cover it."""
    pure = PurePosixPath(path)
    if pure.name in MANIFEST_LOCKS:
        ecosystem, locks = MANIFEST_LOCKS[pure.name]
        return ecosystem, tuple(pure.with_name(lock).as_posix() for lock in locks)
    if "requirements" in pure.name and path.endswith(".in"):
        stem = path.removesuffix(".in")
        return "python", (f"{stem}.lock", f"{stem}.txt")
    return None


def check_manifest_coverage(root: Path) -> list[Finding]:
    """Ensure every Cargo/JS/Python manifest and requirements.in has a tracked lock or inventory."""
    findings: list[Finding] = []
    tracked = set(
        tracked_files(
            root,
            ":(glob)**/Cargo.toml",
            ":(glob)**/Cargo.lock",
            ":(glob)**/package.json",
            ":(glob)**/pnpm-lock.yaml",
            ":(glob)**/package-lock.json",
            ":(glob)**/pyproject.toml",
            ":(glob)**/uv.lock",
            ":(glob)**/*requirements*.in",
            ":(glob)**/*requirements*.txt",
            ":(glob)**/*requirements*.lock",
        )
    )
    for path in sorted(tracked):
        accepted = _accepted_locks(path)
        if accepted is not None and tracked.isdisjoint(accepted[1]):
            findings.append(Finding(accepted[0], path, path, "", "", MISSING_LOCKFILE))
    return findings


def check_cargo_project(
    root: Path,
    manifest: str,
    allowed: frozenset[str],
    exceptions: Exceptions,
    decisions: list[dict[str, Any]],
) -> tuple[int, list[Finding]]:
    """Check all targets and dependency kinds of a locked standalone application."""
    raw = subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--manifest-path", manifest],
        cwd=root,
        stderr=subprocess.PIPE,
        timeout=SUBPROCESS_TIMEOUT,
    )
    data = json.loads(raw)
    packages = data["packages"]
    graph = data["resolve"]
    ids = {pkg["id"] for pkg in packages}
    if not ids or graph["root"] not in ids or ids != {node["id"] for node in graph["nodes"]}:
        raise ValueError(f"cargo_inventory_incomplete:{manifest}")

    findings = []
    for pkg in packages:
        if pkg["id"] == graph["root"]:
            continue
        source = pkg["source"]
        if not source:
            raise ValueError(f"cargo_inventory_unlocked_path:{manifest}")
        name, version = pkg["name"], pkg["version"]
        expression = pkg["license"] or ""
        if source == "registry+https://github.com/rust-lang/crates.io-index":
            expression = exceptions.overrides.get(("cargo", name, version), expression)
        else:
            name = f"{name}@{source}"
        ok, reason = license_decision(
            "cargo", manifest, name, version, expression, allowed, exceptions, decisions
        )
        if not ok:
            findings.append(Finding("cargo", manifest, name, version, expression, reason))
    return len(packages) - 1, findings


def _go_mod_json(mod_dir: Path, *, download: bool, module: str | None = None) -> dict[str, Any]:
    env = {**os.environ, "GOWORK": "off", "GOFLAGS": "-mod=readonly"}
    if download:
        subprocess.run(
            ["mise", "exec", "--", "go", "mod", "download"],
            cwd=mod_dir,
            env=env,
            capture_output=True,
            text=True,
            check=True,
            timeout=SUBPROCESS_TIMEOUT,
        )
    result = subprocess.run(
        [
            "mise",
            "exec",
            "--",
            "go",
            *(["list", "-m", "-json", module] if module else ["mod", "edit", "-json"]),
        ],
        cwd=mod_dir,
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=SUBPROCESS_TIMEOUT,
    )
    data: dict[str, Any] = json.loads(result.stdout)
    return data


def _check_scanner_modules(directory: Path, record: dict[str, Any]) -> None:
    manifest = _go_mod_json(directory, download=False)
    if manifest.get("Replace"):
        raise ValueError("scanner_dependency_replacement")
    required = {item["Path"]: item["Version"] for item in manifest.get("Require") or []}
    if (manifest.get("Module") or {}).get("Path") != record["scanner_module"] or any(
        required.get(record[key]) != record[version]
        for key, version in (("scanner", "scanner_version"), ("dependency", "version"))
    ):
        raise ValueError("scanner_identity")
    for key, version in (("scanner", "scanner_version"), ("dependency", "version")):
        resolved = _go_mod_json(directory, download=False, module=record[key])
        if (
            resolved.get("Path") != record[key]
            or resolved.get("Version") != record[version]
            or resolved.get("Replace")
        ):
            raise ValueError("scanner_identity")


def check_scanner_prerequisites(root: Path, *, now: datetime | None = None) -> None:
    """Enforce the owner's fixed SQLite acceptance before building or using the scanner."""
    expected = {
        "root": SCANNER_ROOT,
        "scanner_module": "github.com/autarchy-ai/props/tools/trivy",
        "scanner": "github.com/aquasecurity/trivy",
        "scanner_version": "v0.77.0",
        "dependency": "modernc.org/sqlite",
        "version": "v1.64.0",
        "accepted_at": "2027-01-01T01:34:19Z",
        "expires_at": "2027-01-28T17:02:34Z",
    }
    directory = root / expected["root"]
    record = strict_files.read_json(directory / "security-acceptance.json", max_bytes=4096)
    if (
        not isinstance(record, dict)
        or set(record) != {*expected, "reason"}
        or any(record[key] != value for key, value in expected.items())
        or not isinstance(record["reason"], str)
        or not record["reason"].strip()
    ):
        raise ValueError("scanner_acceptance_record")
    current = now if now is not None else datetime.now(UTC)
    start = datetime.fromisoformat(record["accepted_at"])
    end = datetime.fromisoformat(record["expires_at"])
    if current.tzinfo is None or not start <= current < end:
        raise ValueError(f"scanner_acceptance_time: valid only until {record['expires_at']}")
    _check_scanner_modules(directory, record)
    if now is None and not start <= datetime.now(UTC) < end:
        raise ValueError(f"scanner_acceptance_time: valid only until {record['expires_at']}")


def _go_replacements(data: dict[str, Any]) -> list[tuple[str, str, str]]:
    """List the old path, new path and new version of each replacement. A local path has no version."""
    replacements: list[tuple[str, str, str]] = []
    for rep in data.get("Replace") or []:
        old_path = str((rep.get("Old") or {}).get("Path", ""))
        new = rep.get("New") or {}
        if old_path:
            replacements.append((old_path, str(new.get("Path", "")), str(new.get("Version", ""))))
    return replacements


def _go_build_modules(mod_dir: Path) -> list[tuple[str, str, str, str]]:
    """List the path, version, new path and new version of each module in the build and tests."""
    env = {**os.environ, "GOWORK": "off", "GOFLAGS": "-mod=readonly"}
    fmt = (
        "{{with .Module}}{{if not .Main}}"
        "{{.Path}}\t{{.Version}}\t"
        "{{if .Replace}}{{.Replace.Path}}\t{{.Replace.Version}}{{end}}"
        "{{end}}{{end}}"
    )
    graph = subprocess.run(
        ["mise", "exec", "--", "go", "list", "-test", "-deps", "-f", fmt, "./..."],
        cwd=mod_dir,
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=SUBPROCESS_TIMEOUT,
    )
    modules = []
    for line in graph.stdout.splitlines():
        parts = line.split("\t")
        if line.strip() and len(parts) >= 2:
            path, ver, rep_path, rep_ver = (*parts, "", "")[:4]
            modules.append((path, ver, rep_path, rep_ver))
    return modules


def _go_resolved_modules(
    mod_dir: Path, *, download: bool
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Return (resolved_requires_union_deps, replaced_old_paths) from native Go graph resolution."""
    data = _go_mod_json(mod_dir, download=download)
    replacements = _go_replacements(data)
    local_replacements = {old for old, _, version in replacements if not version}
    remote_replacements = {old: (new, version) for old, new, version in replacements if version}

    resolved_map: dict[str, str] = {}
    for req in data.get("Require") or []:
        path = str(req.get("Path", ""))
        if path and path not in local_replacements:
            new_path, new_ver = remote_replacements.get(path, (path, str(req.get("Version", ""))))
            resolved_map[new_path] = new_ver

    # Also resolve the complete selected build+test transitive dependency graph.
    for path, ver, rep_path, rep_ver in _go_build_modules(mod_dir):
        if rep_path:
            if rep_ver:
                resolved_map[rep_path] = rep_ver
        elif path and ver and path not in local_replacements:
            resolved_map[path] = ver
    replaced = [(old, new) for old, new, _ in replacements]
    return sorted(resolved_map.items()), replaced


def _go_skip_dirs(mod_file: str, all_mod_files: list[str]) -> list[str]:
    parent = PurePosixPath(mod_file).parent
    skips: list[str] = []
    for other in all_mod_files:
        if other == mod_file:
            continue
        other_parent = PurePosixPath(other).parent
        try:
            rel = other_parent.relative_to(parent)
        except ValueError:
            continue
        skips.extend(["--skip-dirs", rel.as_posix()])
    if parent.as_posix() == ".":
        # .claude/worktrees holds untracked checkouts of other branches.
        for extra in (".venv", ".cache", ".git", ".claude/worktrees"):
            skips.extend(["--skip-dirs", extra])
        skips.extend(["--skip-files", UV_LOCK])
    return skips


def is_scanner_module(name: str) -> bool:
    """Recognize the scanner identity independently of license or executable filename."""
    return name == "github.com/aquasecurity/trivy" or name.startswith(
        "github.com/aquasecurity/trivy/"
    )


def _go_guard_findings(
    label: str,
    resolved: list[tuple[str, str]],
    replaced: list[tuple[str, str]],
    exceptions: Exceptions,
) -> list[Finding]:
    """Apply the IP guards to the modules and replacements of one Go module."""
    findings: list[Finding] = []
    # Scanner permission is confined to its owner module, regardless of license.
    if label != SCANNER_ROOT:
        findings.extend(
            Finding("go", label, name, version, "", "guard_violation:scanner_shipping")
            for name, version in {**dict(resolved), **dict(replaced)}.items()
            if is_scanner_module(name) or is_scanner_module(version)
        )

    # Guard 1: GPL/OFL tool modules must never enter shipping Go modules.
    if label not in TOOLS_ONLY_GO_ROOTS:
        findings.extend(
            Finding("go", label, pkg, ver, "", "guard_violation:tool_only_module")
            for pkg, ver in resolved
            if pkg in exceptions.tools_only_go_packages
        )

    # Guard 2: MPL-2.0 modules must remain unmodified (no go.mod replace/fork).
    scanner_scopes = {entry[2] for entry in exceptions.scoped if entry[:2] == ("go", SCANNER_ROOT)}
    for old_path, new_path in replaced:
        paths = {old_path, new_path}
        if paths & exceptions.mpl_go_packages:
            findings.append(
                Finding("go", label, old_path, new_path, "MPL-2.0", "guard_violation:mpl_replace")
            )
        elif label == SCANNER_ROOT and paths & scanner_scopes:
            reason = "guard_violation:scanner_dependency_replace"
            findings.append(Finding("go", label, old_path, new_path, "", reason))
    return findings


def _json_report(tool: str, command: list[str], cwd: Path) -> tuple[Any, str]:
    """Run a scanner and return its JSON report, or the reason for its failure."""
    try:
        proc = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
            timeout=SUBPROCESS_TIMEOUT,
        )
        if proc.returncode != 0:
            return None, f"scanner_error:{tool}_exit_{proc.returncode}"
        return json.loads(proc.stdout), ""
    except (subprocess.SubprocessError, json.JSONDecodeError, OSError) as error:
        return None, f"scanner_error:{type(error).__name__}"


def _trivy_report(root: Path, mod_dir: Path, skip_args: list[str]) -> tuple[Any, str]:
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as cfg:
        cfg.write("{}\n")
        empty_cfg = Path(cfg.name)
    command = [
        str(root / "tools/bin/trivy"),
        "fs",
        "--scanners",
        "license",
        "--format",
        "json",
        "--quiet",
        "--skip-check-update",
        "--config",
        str(empty_cfg),
        *skip_args,
        str(mod_dir),
    ]
    try:
        return _json_report("trivy", command, root)
    finally:
        empty_cfg.unlink(missing_ok=True)


def _observed_go_licenses(report: dict[str, Any]) -> dict[str, set[str]]:
    """Group the license names of a Trivy report by Go package."""
    observed: dict[str, set[str]] = {}
    for result in report.get("Results") or []:
        if not str(result.get("Target", "")).endswith("go.mod"):
            continue
        for entry in result.get("Licenses") or []:
            pkg = str(entry.get("PkgName", ""))
            if pkg:
                observed.setdefault(pkg, set()).add(str(entry.get("Name", "")))
    return observed


def _go_license_findings(
    label: str,
    resolved: list[tuple[str, str]],
    observed: dict[str, set[str]],
    allowed: frozenset[str],
    exceptions: Exceptions,
    decisions: list[dict[str, Any]] | None,
) -> list[Finding]:
    """Decide each resolved module, and each package that only Trivy reports."""
    findings: list[Finding] = []
    for pkg, ver in resolved:
        override = exceptions.overrides.get(("go", pkg, ver))
        licenses = observed.get(pkg, set()) if override is None else {override}
        if not licenses:
            findings.append(Finding("go", label, pkg, ver, "", "missing"))
        for lic_name in sorted(licenses):
            findings += license_findings(
                "go", label, pkg, ver, lic_name, allowed, exceptions, decisions
            )
    for pkg in sorted(observed.keys() - dict(resolved).keys()):
        for lic_name in sorted(observed[pkg]):
            findings += license_findings(
                "go", label, pkg, "trivy-only", lic_name, allowed, None, decisions
            )
    return findings


def check_go_module(
    root: Path,
    mod_file: str,
    all_mod_files: list[str],
    allowed: frozenset[str],
    exceptions: Exceptions,
    *,
    download: bool,
    decisions: list[dict[str, Any]] | None = None,
    observations: dict[str, Any] | None = None,
) -> tuple[int, list[Finding]]:
    """Scan one Go module against the allowlist, exceptions, and IP guards."""
    mod_dir = root / PurePosixPath(mod_file).parent
    label = PurePosixPath(mod_file).parent.as_posix()
    try:
        resolved, replaced = _go_resolved_modules(mod_dir, download=download)
    except (subprocess.SubprocessError, ValueError, OSError) as error:
        return 0, [Finding("go", label, mod_file, "", "", f"scanner_error:{type(error).__name__}")]

    findings = _go_guard_findings(label, resolved, replaced, exceptions)
    report, failure = _trivy_report(root, mod_dir, _go_skip_dirs(mod_file, all_mod_files))
    if failure:
        return len(resolved), [Finding("go", label, mod_file, "", "", failure)]
    if observations is not None:
        observations[mod_file] = report

    observed = _observed_go_licenses(report)
    if resolved and not observed:
        return len(resolved), [
            Finding("go", label, mod_file, "", "", "incomplete_inventory:no_trivy_results")
        ]
    findings += _go_license_findings(label, resolved, observed, allowed, exceptions, decisions)
    return len(resolved), findings


def _is_non_registry(meta: Any) -> bool:
    resolution = meta.get("resolution") if isinstance(meta, dict) else None
    return isinstance(resolution, dict) and not resolution.keys().isdisjoint(
        {"tarball", "directory", "commit"}
    )


def _pnpm_package_entries(doc: dict[str, Any]) -> list[tuple[str, str, Any]]:
    """Return the name, version and metadata of each package in one lockfile document."""
    pkg_map = doc.get("packages")
    if not isinstance(pkg_map, dict):
        return []
    entries = [
        (*key.rpartition("@")[::2], meta) for key, meta in pkg_map.items() if isinstance(key, str)
    ]
    return [(name, version, meta) for name, version, meta in entries if name and version]


def _pnpm_lock_packages(path: Path) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    """Return (all_packages, non_registry_packages) from pnpm-lock.yaml."""
    raw = strict_files.read_regular(path, MAX_LOCK_BYTES).decode("utf-8")
    docs = [doc for doc in yaml.safe_load_all(raw) if isinstance(doc, dict)]
    if not docs:
        raise ValueError("pnpm_lock_empty")
    # The first of several documents can hold only the configuration of pnpm.
    if len(docs) > 1 and docs[0].get("importers") == {".": {}}:
        docs = docs[1:]
    entries = [entry for doc in docs for entry in _pnpm_package_entries(doc)]
    return (
        {(name, version) for name, version, _ in entries},
        {(name, version) for name, version, meta in entries if _is_non_registry(meta)},
    )


def _fetch_json_with_retry(url: str, *, max_attempts: int = 3) -> Any | None:
    """Fetch JSON over HTTPS, retrying transient network errors without retrying HTTP 4xx."""
    for attempt in range(max_attempts):
        try:
            with urllib.request.urlopen(url, timeout=HTTP_TIMEOUT) as response:
                return json.loads(response.read(2 * 1024 * 1024))
        except urllib.error.HTTPError as error:
            if error.code < 500 or attempt == max_attempts - 1:
                raise
        except (json.JSONDecodeError, OSError):
            if attempt == max_attempts - 1:
                return None
        time.sleep(0.5 * (attempt + 1))
    return None


def _fetch_npm_license(name: str, version: str) -> str | None:
    encoded = name.replace("/", "%2F")
    url = f"https://registry.npmjs.org/{encoded}/{version}"
    try:
        data = _fetch_json_with_retry(url)
    except urllib.error.HTTPError:
        return None
    if not isinstance(data, dict):
        return None
    lic = data.get("license")
    if isinstance(lic, str):
        return lic
    if isinstance(lic, dict) and isinstance(lic.get("type"), str):
        return str(lic["type"])
    return None


def _pnpm_report_entries(report: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Return the name, version and license of each package in a pnpm license report."""
    return [
        (str(item.get("name", "")), str(version), str(expression))
        for expression, items in sorted(report.items())
        if isinstance(items, list)
        for item in items
        if isinstance(item, dict)
        for version in item.get("versions") or []
    ]


def check_pnpm_project(
    root: Path,
    lock_file: str,
    allowed: frozenset[str],
    exceptions: Exceptions,
    *,
    fetch_metadata: bool,
    decisions: list[dict[str, Any]] | None = None,
    observations: dict[str, Any] | None = None,
) -> tuple[int, list[Finding]]:
    """Check a pnpm project using pnpm licenses list cross-checked with pnpm-lock.yaml."""
    project_dir = root / PurePosixPath(lock_file).parent
    label = PurePosixPath(lock_file).parent.as_posix()
    findings: list[Finding] = []
    try:
        expected, non_registry = _pnpm_lock_packages(root / lock_file)
    except (OSError, ValueError, yaml.YAMLError) as error:
        return 0, [Finding("js", label, lock_file, "", "", f"scanner_error:{type(error).__name__}")]
    if not expected:
        return 0, [Finding("js", label, lock_file, "", "", "incomplete_inventory:empty_lockfile")]

    command = ["mise", "exec", "--", "pnpm", "licenses", "list", "--json"]
    report, failure = _json_report("pnpm", command, project_dir)
    if failure:
        return len(expected), [Finding("js", label, lock_file, "", "", failure)]
    if observations is not None:
        observations[lock_file] = report
    if not isinstance(report, dict) or not report:
        return len(expected), [
            Finding("js", label, lock_file, "", "", "incomplete_inventory:no_pnpm_results")
        ]

    entries = _pnpm_report_entries(report)
    for name, version, expression in entries:
        findings += license_findings(
            "js", label, name, version, expression, allowed, exceptions, decisions
        )
    seen = {(name, version) for name, version, _ in entries}
    for name, version in sorted(expected - seen):
        if (name, version) in non_registry:
            findings.append(
                Finding("js", label, name, version, "", "guard_violation:non_registry_source")
            )
            continue
        fetched = _fetch_npm_license(name, version) if fetch_metadata else None
        if fetched is None:
            findings.append(Finding("js", label, name, version, "", "missing"))
            continue
        findings += license_findings(
            "js", label, name, version, fetched, allowed, exceptions, decisions
        )
    return len(expected), findings


def check_npm_lock(
    root: Path,
    lock_file: str,
    allowed: frozenset[str],
    exceptions: Exceptions,
    *,
    decisions: list[dict[str, Any]] | None = None,
) -> tuple[int, list[Finding]]:
    """Check an npm lockfileVersion 2/3 package-lock.json directly."""
    label = PurePosixPath(lock_file).parent.as_posix()
    findings: list[Finding] = []
    try:
        data = strict_files.read_json(root / lock_file, max_bytes=MAX_LOCK_BYTES)
    except (OSError, ValueError) as error:
        return 0, [Finding("js", label, lock_file, "", "", f"scanner_error:{type(error).__name__}")]
    if not isinstance(data, dict) or data.get("lockfileVersion") not in {2, 3}:
        return 0, [Finding("js", label, lock_file, "", "", "scanner_error:unsupported_lockfile")]
    packages = data.get("packages")
    if not isinstance(packages, dict) or len(packages) <= 1:
        return 0, [Finding("js", label, lock_file, "", "", "incomplete_inventory:empty_lockfile")]

    checked = 0
    for pkg_path, info in sorted(packages.items()):
        if pkg_path == "" or not isinstance(info, dict):
            continue
        checked += 1
        version = str(info.get("version", ""))
        lic = info.get("license")
        if not isinstance(lic, str):
            findings.append(Finding("js", label, pkg_path, version, "", "missing"))
            continue
        ok, reason = license_decision(
            "js", label, pkg_path, version, lic, allowed, exceptions, decisions
        )
        if not ok:
            findings.append(Finding("js", label, pkg_path, version, lic, reason))
    return checked, findings


def local_python_metadata() -> dict[tuple[str, str], tuple[str, str]]:
    """Index installed distribution metadata by exact normalized (name, version)."""
    result: dict[tuple[str, str], tuple[str, str]] = {}
    for dist in importlib.metadata.distributions():
        raw_name = dist.metadata.get("Name")
        if not raw_name:
            continue
        name = normalize_python_name(raw_name)
        ver = dist.version
        lic_expr = dist.metadata.get("License-Expression")
        if isinstance(lic_expr, str) and lic_expr.strip():
            result[(name, ver)] = ("expr", lic_expr.strip())
            continue
        legacy = (dist.metadata.get("License") or "").strip()
        if legacy and legacy.upper() != "UNKNOWN" and "\n" not in legacy:
            result[(name, ver)] = ("legacy", legacy)
            continue
        classifiers = [
            c.split(":: ")[-1] for c in dist.metadata.get_all("Classifier", []) if "License" in c
        ]
        if classifiers:
            result[(name, ver)] = ("classifier", " | ".join(classifiers))
        else:
            result[(name, ver)] = ("missing", "")
    return result


def _fetch_pypi_metadata(name: str, version: str) -> tuple[str, str]:
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    try:
        data = _fetch_json_with_retry(url)
    except urllib.error.HTTPError as error:
        return ("missing", f"http_{error.code}")
    if data is None:
        return ("missing", "fetch_error")
    info = data.get("info") if isinstance(data, dict) else None
    if not isinstance(info, dict):
        return ("missing", "")
    lic_expr = info.get("license_expression")
    if isinstance(lic_expr, str) and lic_expr.strip():
        return ("expr", lic_expr.strip())
    legacy = (info.get("license") or "").strip()
    if legacy and legacy.upper() != "UNKNOWN" and "\n" not in legacy:
        return ("legacy", legacy)
    classifiers = [
        c.split(":: ")[-1] for c in (info.get("classifiers") or []) if "License" in str(c)
    ]
    if classifiers:
        return ("classifier", " | ".join(classifiers))
    return ("missing", "")


def _is_named_package(pkg: Any) -> bool:
    return (
        isinstance(pkg, dict)
        and isinstance(pkg.get("name"), str)
        and isinstance(pkg.get("version"), str)
        and bool(pkg["version"])
    )


def _parse_uv_lock(path: Path) -> tuple[list[tuple[str, str, str]], list[Finding]]:
    """Return (packages_with_source, guard_findings) preserving source identity for every entry."""
    raw = strict_files.read_regular(path, MAX_LOCK_BYTES)
    data = tomllib.loads(raw.decode("utf-8"))
    packages: list[tuple[str, str, str]] = []
    guard_findings: list[Finding] = []
    for pkg in filter(_is_named_package, data.get("package", [])):
        name, version, source = (
            normalize_python_name(pkg["name"]),
            pkg["version"],
            pkg.get("source"),
        )
        origin = source if isinstance(source, dict) else {}
        if origin.get("virtual") == ".":
            continue
        if origin.get("registry") == PYPI_REGISTRY:
            packages.append((name, version, PYPI_REGISTRY))
        else:
            src_label = str(source) if source is not None else "missing_source"
            guard_findings.append(
                Finding("python", path.name, name, version, src_label, NON_PYPI_SOURCE)
            )
    return packages, guard_findings


def _logical_lines(raw: str) -> list[str]:
    """Join continued lines. Remove empty lines and comments."""
    lines: list[str] = []
    current = ""
    for line in raw.splitlines():
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            current += stripped[:-1].strip() + " "
        else:
            lines.append((current + stripped.strip()).strip())
            current = ""
    lines.append(current.strip())
    return [line for line in lines if line and not line.startswith("#")]


def _included_file(root: Path, rel_path: str, target: str) -> str | None:
    """Return the repository path of an included file, or None if it is not in the repository."""
    resolved = (root / PurePosixPath(rel_path).parent / target).resolve()
    if not resolved.is_relative_to(root.resolve()) or not resolved.is_file():
        return None
    return resolved.relative_to(root.resolve()).as_posix()


@dataclass
class _Requirements:
    """The collected pins, unpinned lines and guard findings of one requirements file."""

    root: Path
    rel_path: str
    visited: set[str]
    pins: list[tuple[str, str, str]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    guard_findings: list[Finding] = field(default_factory=list)

    def reject(self, package: str, line: str, reason: str) -> None:
        self.guard_findings.append(Finding("python", self.rel_path, package, "", line, reason))

    def directive(self, line: str) -> None:
        tokens = line.split()
        if tokens[0] in {"-r", "--requirement"} and len(tokens) == 2:
            self.include(tokens[1], line)
        elif tokens[0] not in SAFE_REQ_DIRECTIVES:
            self.reject(tokens[0], line, UNSUPPORTED_DIRECTIVE)

    def include(self, target: str, line: str) -> None:
        included = _included_file(self.root, self.rel_path, target)
        if included is None:
            self.reject(target, line, "guard_violation:unsupported_include")
            return
        pins, errors, guards = _parse_requirements_file(self.root, included, visited=self.visited)
        self.pins += pins
        self.errors += errors
        self.guard_findings += guards

    def requirement(self, line: str) -> None:
        requirement = line.split(";", 1)[0].split(" --", 1)[0].strip()
        match = REQ_PIN.match(requirement)
        if any(option in line for option in SOURCE_OPTIONS):
            self.reject(line.split()[0], line, UNSUPPORTED_DIRECTIVE)
        elif " @ " in requirement:
            self.reject(requirement.split(" @ ", 1)[0].strip(), requirement, NON_PYPI_SOURCE)
        elif match:
            self.pins.append((normalize_python_name(match.group(1)), match.group(2), PYPI_REGISTRY))
        else:
            self.errors.append(requirement)


def _parse_requirements_file(
    root: Path,
    rel_path: str,
    *,
    visited: set[str] | None = None,
) -> tuple[list[tuple[str, str, str]], list[str], list[Finding]]:
    """Parse pinned requirement lines, follow bounded tracked -r includes, reject bad directives."""
    seen = visited if visited is not None else set()
    if rel_path in seen:
        return [], [], []
    seen.add(rel_path)

    full = root / rel_path
    if full.resolve() != full.absolute() or not full.resolve().is_relative_to(root.resolve()):
        return (
            [],
            [],
            [Finding("python", rel_path, rel_path, "", "", "guard_violation:path_escape")],
        )

    parsed = _Requirements(root, rel_path, seen)
    for line in _logical_lines(strict_files.read_regular(full, MAX_LOCK_BYTES).decode("utf-8")):
        if line.startswith("-"):
            parsed.directive(line)
        else:
            parsed.requirement(line)
    return parsed.pins, parsed.errors, parsed.guard_findings


def _is_allowed_ansible_import(module_name: str, local_module_utils: frozenset[str]) -> bool:
    if not module_name.startswith("ansible"):
        return True
    if module_name == ALLOWED_ANSIBLE_IMPORT:
        return True
    if module_name.startswith("ansible.module_utils."):
        tail = module_name.removeprefix("ansible.module_utils.")
        return tail in local_module_utils
    return False


def _role_module_utils(rel: str, all_paths: set[str]) -> frozenset[str]:
    """Return tracked module_utils stems owned by the importing file's enclosing role/directory."""
    pure = PurePosixPath(rel)
    candidates: set[str] = set()
    for parent in pure.parents:
        base = "" if parent.as_posix() == "." else parent.as_posix() + "/"
        prefix = f"{base}module_utils/"
        for path in all_paths:
            if path.startswith(prefix) and path.endswith(".py"):
                sub = path.removeprefix(prefix).removesuffix(".py").replace("/", ".")
                candidates.add(sub)
        if candidates:
            break
    return frozenset(candidates)


def _dynamic_import_target(node: ast.Call) -> str | None:
    """Extract a constant module name from importlib.import_module / __import__ / spec calls."""
    func = node.func
    name: str | None = None
    if isinstance(func, ast.Name) and func.id in {"__import__", "import_module"}:
        name = func.id
    elif isinstance(func, ast.Attribute) and func.attr in {
        "import_module",
        "spec_from_file_location",
    }:
        name = func.attr
    if name is None or not node.args:
        return None
    arg = node.args[0]
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        return arg.value
    return None


def _check_import_name(
    rel: str,
    mod_name: str,
    local_module_utils: frozenset[str],
    findings: list[Finding],
) -> None:
    top = mod_name.split(".", 1)[0]
    if top in FORBIDDEN_PYTHON_IMPORTS:
        findings.append(
            Finding("python", rel, mod_name, "", "", "guard_violation:forbidden_import")
        )
    elif not _is_allowed_ansible_import(mod_name, local_module_utils):
        findings.append(
            Finding("python", rel, mod_name, "", "", "guard_violation:non_bsd_ansible_import")
        )


def _is_test_path(rel: str) -> bool:
    pure = PurePosixPath(rel)
    return (
        pure.name.startswith("test_")
        or pure.name.endswith("_test.py")
        or not {"tests", "testdata"}.isdisjoint(pure.parts)
    )


def _imported_names(node: ast.AST) -> list[str]:
    """Return the module names that a syntax node imports."""
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    if isinstance(node, ast.ImportFrom) and node.module:
        return [node.module]
    dynamic = _dynamic_import_target(node) if isinstance(node, ast.Call) else None
    return [] if dynamic is None else [dynamic]


def check_python_import_guards(root: Path, rel_paths: list[str] | None = None) -> list[Finding]:
    """Guards 3 & 4: enforce Ansible BSD-only and barman/psycopg non-import boundaries."""
    paths = rel_paths if rel_paths is not None else tracked_files(root, ":(glob)**/*.py")
    all_paths = set(paths)
    findings: list[Finding] = []
    for rel in paths:
        full = root / rel
        if _is_test_path(rel) or not full.is_file():
            continue
        try:
            tree = ast.parse(full.read_text(encoding="utf-8"), filename=rel)
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        local_utils = _role_module_utils(rel, all_paths)
        for node in ast.walk(tree):
            for name in _imported_names(node):
                _check_import_name(rel, name, local_utils, findings)
    return findings


def _python_pin_findings(
    source: str,
    name: str,
    version: str,
    cache: dict[tuple[str, str], tuple[str, str]],
    allowed: frozenset[str],
    exceptions: Exceptions,
    *,
    fetch_metadata: bool,
    decisions: list[dict[str, Any]] | None,
) -> list[Finding]:
    """Decide one pinned PyPI package from its override or its metadata."""
    override = exceptions.overrides.get(("python", name, version))
    if override is not None:
        return license_findings(
            "python", source, name, version, override, allowed, exceptions, decisions
        )
    key = (name, version)
    if key not in cache:
        cache[key] = _fetch_pypi_metadata(name, version) if fetch_metadata else ("missing", "")
    kind, value = cache[key]
    if not _is_excepted(exceptions, "python", source, name, version, value):
        if kind == "missing":
            return [Finding("python", source, name, version, value, "missing")]
        if kind == "classifier":
            return [Finding("python", source, name, version, value, "unsupported_metadata")]
    return license_findings("python", source, name, version, value, allowed, exceptions, decisions)


def check_python_sources(
    root: Path,
    sources: list[str],
    allowed: frozenset[str],
    exceptions: Exceptions,
    *,
    fetch_metadata: bool,
    decisions: list[dict[str, Any]] | None = None,
) -> tuple[int, list[Finding]]:
    """Check all Python lockfiles and pinned requirement files."""
    cache = dict(local_python_metadata())
    findings: list[Finding] = []
    total_entries = 0

    for source in sources:
        unpinned: list[str] = []
        try:
            if source.endswith(UV_LOCK):
                pins, guard_findings = _parse_uv_lock(root / source)
            else:
                pins, unpinned, guard_findings = _parse_requirements_file(root, source)
        except (OSError, ValueError) as error:
            findings.append(
                Finding("python", source, source, "", "", f"scanner_error:{type(error).__name__}")
            )
            continue
        findings += guard_findings
        if not pins and not unpinned and not guard_findings:
            findings.append(
                Finding("python", source, source, "", "", "incomplete_inventory:empty_file")
            )
        findings += [
            Finding("python", source, bad, "", "", "incomplete_inventory:unpinned")
            for bad in unpinned
        ]
        total_entries += len(pins)
        for name, version, origin in pins:
            if origin != PYPI_REGISTRY:
                findings.append(Finding("python", source, name, version, origin, NON_PYPI_SOURCE))
                continue
            findings += _python_pin_findings(
                source,
                name,
                version,
                cache,
                allowed,
                exceptions,
                fetch_metadata=fetch_metadata,
                decisions=decisions,
            )
    return total_entries, findings


@dataclass
class Scan:
    """The policy, the options and the collected results of one license check."""

    root: Path
    allowed: frozenset[str]
    exceptions: Exceptions
    download_go: bool
    fetch_metadata: bool
    findings: list[Finding] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=lambda: dict.fromkeys(ECOSYSTEMS, 0))
    roots: dict[str, list[str]] = field(default_factory=lambda: {eco: [] for eco in ECOSYSTEMS})
    decisions: list[dict[str, Any]] = field(default_factory=list)
    observations: dict[str, Any] = field(default_factory=dict)

    def add(self, ecosystem: str, result: tuple[int, list[Finding]]) -> None:
        count, findings = result
        self.counts[ecosystem] += count
        self.findings += findings

    def cargo(self) -> None:
        paths = tracked_files(self.root, ":(glob)**/Cargo.toml", ":(glob)**/Cargo.lock")
        self.roots["cargo"] = paths
        for manifest in paths:
            if PurePosixPath(manifest).name != "Cargo.toml":
                continue
            if str(PurePosixPath(manifest).with_name("Cargo.lock")) not in paths:
                raise ValueError(f"cargo_inventory_missing_lock:{manifest}")
            result = check_cargo_project(
                self.root, manifest, self.allowed, self.exceptions, self.decisions
            )
            self.add("cargo", result)

    def go(self) -> None:
        go_mods = discover_go_modules(self.root)
        self.roots["go"] = go_mods
        for mod_file in go_mods:
            result = check_go_module(
                self.root,
                mod_file,
                go_mods,
                self.allowed,
                self.exceptions,
                download=self.download_go,
                decisions=self.decisions,
                observations=self.observations,
            )
            self.add("go", result)

    def js(self) -> None:
        pnpm_locks, npm_locks = discover_js_projects(self.root)
        self.roots["js"] = pnpm_locks + npm_locks
        for lock_file in pnpm_locks:
            result = check_pnpm_project(
                self.root,
                lock_file,
                self.allowed,
                self.exceptions,
                fetch_metadata=self.fetch_metadata,
                decisions=self.decisions,
                observations=self.observations,
            )
            self.add("js", result)
        for lock_file in npm_locks:
            result = check_npm_lock(
                self.root, lock_file, self.allowed, self.exceptions, decisions=self.decisions
            )
            self.add("js", result)

    def python(self) -> None:
        sources = discover_python_sources(self.root)
        self.roots["python"] = sources
        result = check_python_sources(
            self.root,
            sources,
            self.allowed,
            self.exceptions,
            fetch_metadata=self.fetch_metadata,
            decisions=self.decisions,
        )
        self.add("python", result)
        self.findings += check_python_import_guards(self.root)


def _sort_key(finding: Finding) -> tuple[str, ...]:
    return (
        finding.ecosystem,
        finding.reason,
        finding.license,
        finding.package,
        finding.version,
        finding.root,
    )


def _reject_decisions(findings: list[Finding], decisions: list[dict[str, Any]]) -> None:
    """Mark the decisions that a finding rejects. Add a decision for each other finding."""
    for finding in findings:
        matching = [
            d
            for d in decisions
            if all(d[key] == getattr(finding, key) for key in ("ecosystem", "root", "package"))
            and (d["version"] == finding.version or finding.reason.startswith("guard_violation:"))
        ]
        for decision in matching:
            decision["decision"] = "rejected"
            decision.setdefault("reasons", []).append(finding.reason)
        if not matching:
            decisions.append(
                {
                    **asdict(finding),
                    "selected_grant": "",
                    "basis": finding.reason,
                    "decision": "rejected",
                }
            )


def _file_sha256(path: Path, max_bytes: int) -> str:
    return hashlib.sha256(strict_files.read_regular(path, max_bytes)).hexdigest()


def _source_revision(root: Path) -> str | None:
    revision = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=SUBPROCESS_TIMEOUT,
        check=False,
    )
    return revision.stdout.strip() if revision.returncode == 0 else None


def run_check(
    root: Path,
    policy_path: Path,
    *,
    exceptions_path: Path | None = EXCEPTIONS_PATH,
    ecosystem: str = "all",
    download_go: bool = False,
    fetch_metadata: bool = False,
    verify_policy_digest: bool = True,
    guards_only: bool = False,
) -> dict[str, Any]:
    """Run license checks and IP guards across selected ecosystems."""
    if guards_only:
        guards = check_python_import_guards(root) + check_manifest_coverage(root)
        return {
            "policy": str(policy_path),
            "allowed_count": 0,
            "roots": {eco: [] for eco in ECOSYSTEMS},
            "checked": dict.fromkeys(ECOSYSTEMS, 0),
            "finding_count": len(guards),
            "findings": [asdict(f) for f in sorted(guards, key=_sort_key)],
        }
    allowed = load_allowlist(
        policy_path, expected_sha256=POLICY_SHA256 if verify_policy_digest else None
    )
    scan = Scan(root, allowed, load_exceptions(exceptions_path), download_go, fetch_metadata)
    if ecosystem == "all":
        scan.findings += check_manifest_coverage(root)
    steps = {"cargo": scan.cargo, "go": scan.go, "js": scan.js, "python": scan.python}
    for name, step in steps.items():
        if ecosystem in {"all", name}:
            step()

    scan.findings.sort(key=_sort_key)
    _reject_decisions(scan.findings, scan.decisions)
    return {
        "policy": str(policy_path),
        "policy_sha256": _file_sha256(policy_path, MAX_POLICY_BYTES),
        "exceptions_sha256": _file_sha256(exceptions_path, MAX_POLICY_BYTES)
        if exceptions_path and exceptions_path.is_file()
        else None,
        "source_revision": _source_revision(root),
        "inputs": {
            name: _file_sha256(root / name, MAX_LOCK_BYTES)
            for names in scan.roots.values()
            for name in names
            if (root / name).is_file()
        },
        "decisions": scan.decisions,
        "observations": scan.observations,
        "allowed_count": len(allowed),
        "roots": scan.roots,
        "checked": scan.counts,
        "finding_count": len(scan.findings),
        "findings": [asdict(f) for f in scan.findings],
    }


def _print_text(report: dict[str, Any]) -> None:
    grouped: dict[tuple[str, str, str, str, str], set[str]] = {}
    for item in report["findings"]:
        key = (
            item["ecosystem"],
            item["reason"],
            item["license"],
            item["package"],
            item["version"],
        )
        grouped.setdefault(key, set()).add(item["root"])
    for (eco, reason, lic, pkg, ver), where in sorted(grouped.items()):
        ver_part = f"@{ver}" if ver else ""
        lic_part = f" [{lic}]" if lic else ""
        roots_part = ", ".join(sorted(where))
        print(f"{eco} {reason}: {pkg}{ver_part}{lic_part} ({roots_part})", file=sys.stderr)
    print(
        f"Checked go={report['checked']['go']} js={report['checked']['js']} "
        f"python={report['checked']['python']} cargo={report['checked']['cargo']} against {report['allowed_count']} Blue Oak IDs; "
        f"{len(grouped)} unique failing entries ({report['finding_count']} total).",
        file=sys.stderr if report["finding_count"] else sys.stdout,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--policy", type=Path, default=POLICY_PATH)
    parser.add_argument("--exceptions", type=Path, default=EXCEPTIONS_PATH)
    parser.add_argument(
        "--ecosystem", choices=("all", "go", "js", "python", "cargo"), default="all"
    )
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--download-go", action="store_true")
    parser.add_argument("--fetch-metadata", action="store_true")
    parser.add_argument("--guards-only", action="store_true")
    parser.add_argument("--scanner-prerequisites", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.scanner_prerequisites:
            check_scanner_prerequisites(args.root.resolve())
            return 0
        report = run_check(
            args.root.resolve(),
            args.policy.resolve(),
            exceptions_path=args.exceptions.resolve(),
            ecosystem=args.ecosystem,
            download_go=args.download_go,
            fetch_metadata=args.fetch_metadata,
            verify_policy_digest=args.policy.resolve() == POLICY_PATH.resolve(),
            guards_only=args.guards_only,
        )
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"license_check_error: {error}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        _print_text(report)
    return 1 if report["finding_count"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

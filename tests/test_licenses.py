"""Tests for the Blue Oak Council dependency license allowlist checker and IP guards."""

from __future__ import annotations

import email.message
import importlib.metadata
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

from scripts import check_licenses

ROOT = Path(__file__).resolve().parents[1]
EMPTY_EXCEPTIONS = check_licenses.Exceptions({}, frozenset(), frozenset(), frozenset(), frozenset())


class ScannerAcceptanceTest(unittest.TestCase):
    def test_tools_remain_isolated_from_shipping_code(self) -> None:
        package = "example.com/linter"
        exceptions = check_licenses.Exceptions(
            {},
            frozenset({("go", "tools", package, "v1.0.0", "GPL-3.0-only")}),
            frozenset(),
            frozenset({package}),
            frozenset(),
        )
        report = json.dumps(
            {
                "Results": [
                    {"Target": "go.mod", "Licenses": [{"PkgName": package, "Name": "GPL-3.0-only"}]}
                ]
            }
        )
        for owner in ("tools", "."):
            with (
                self.subTest(owner=owner),
                patch.object(
                    check_licenses, "_go_resolved_modules", return_value=([(package, "v1.0.0")], [])
                ),
                patch.object(
                    subprocess, "run", return_value=subprocess.CompletedProcess([], 0, report, "")
                ),
            ):
                _, findings = check_licenses.check_go_module(
                    self.root,
                    owner + "/go.mod",
                    [owner + "/go.mod"],
                    frozenset(),
                    exceptions,
                    download=False,
                )
                self.assertEqual(bool(findings), owner == ".")
                if owner == ".":
                    self.assertIn("guard_violation:tool_only_module", [f.reason for f in findings])

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.policy = self.root / "tools/trivy/security-acceptance.json"
        self.policy.parent.mkdir(parents=True)
        self.record = {
            "root": "tools/trivy",
            "scanner_module": "github.com/autarchy-ai/props/tools/trivy",
            "scanner": "github.com/aquasecurity/trivy",
            "scanner_version": "v0.77.0",
            "dependency": "modernc.org/sqlite",
            "version": "v1.64.0",
            "accepted_at": "2027-01-01T01:34:19Z",
            "expires_at": "2027-01-28T17:02:34Z",
            "reason": "User-approved temporary acceptance of the missing SQLite backports.",
        }
        self.policy.write_text(json.dumps(self.record))
        self.start = datetime(2027, 1, 1, 1, 34, 19, tzinfo=UTC)
        self.end = datetime(2027, 1, 28, 17, 2, 34, tzinfo=UTC)
        self.manifest = {
            "Module": {"Path": self.record["scanner_module"]},
            "Require": [
                {"Path": self.record["scanner"], "Version": self.record["scanner_version"]},
                {"Path": self.record["dependency"], "Version": self.record["version"]},
            ],
        }

    def check(self, now: datetime | None = None) -> None:
        modules = [
            self.manifest,
            {"Path": self.record["scanner"], "Version": self.record["scanner_version"]},
            {"Path": self.record["dependency"], "Version": self.record["version"]},
        ]
        with patch.object(check_licenses, "_go_mod_json", side_effect=modules):
            check_licenses.check_scanner_prerequisites(self.root, now=now or self.start)

    def test_scanner_acceptance_window(self) -> None:
        self.check(self.start)
        self.check(self.end - timedelta(microseconds=1))
        for now in (self.start - timedelta(microseconds=1), self.end, self.end + timedelta(days=1)):
            with self.subTest(now=now), self.assertRaisesRegex(ValueError, "acceptance_time"):
                self.check(now)

    def test_scanner_acceptance_expires_during_module_resolution(self) -> None:
        modules = [
            self.manifest,
            {"Path": self.record["scanner"], "Version": self.record["scanner_version"]},
            {"Path": self.record["dependency"], "Version": self.record["version"]},
        ]
        with (
            patch.object(check_licenses, "_go_mod_json", side_effect=modules),
            patch.object(check_licenses, "datetime", wraps=datetime) as clock,
            self.assertRaisesRegex(ValueError, "acceptance_time"),
        ):
            clock.now.side_effect = [self.start, self.end]
            check_licenses.check_scanner_prerequisites(self.root)

    def test_scanner_acceptance_record(self) -> None:
        for changes in (
            {"root": "packs"},
            {"version": "v1.64.1"},
            {"scanner_version": "v0.78.0"},
            {"accepted_at": "2027-01-02T01:34:19Z"},
            {"expires_at": "2027-01-29T17:02:34Z"},
            {"expires_at": "2027-01-28T17:02:34"},
            {"expires_at": None},
            {"reason": ""},
            {"extra": "ignored"},
        ):
            with self.subTest(changes=changes):
                self.policy.write_text(json.dumps({**self.record, **changes}))
                with self.assertRaises(ValueError):
                    self.check()
        self.policy.write_text(json.dumps({k: v for k, v in self.record.items() if k != "version"}))
        with self.assertRaises(ValueError):
            self.check()
        self.policy.write_text('{"root":"tools/trivy","root":"packs"}')
        with self.assertRaisesRegex(ValueError, "file_duplicate_key"):
            self.check()
        self.policy.unlink()
        self.policy.symlink_to(self.root / "foreign")
        with self.assertRaisesRegex(ValueError, "file_link"):
            self.check()

    def test_scanner_acceptance_rejects_manifest_changes(self) -> None:
        for key in ("Module", "Require"):
            original = self.manifest[key]
            self.manifest[key] = {} if key == "Module" else []
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "scanner_identity"):
                self.check()
            self.manifest[key] = original
        for version in (None, "v1.64.0"):
            self.manifest["Replace"] = [
                {
                    "Old": {"Path": "modernc.org/sqlite", "Version": version},
                    "New": {"Path": "../other"},
                }
            ]
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "replacement"):
                self.check()

    def test_scanner_acceptance_rejects_resolved_substitution(self) -> None:
        for changes in ({"Version": "v1.65.0"}, {"Replace": {"Path": "../other"}}):
            module = {"Path": "modernc.org/sqlite", "Version": "v1.64.0", **changes}
            with (
                self.subTest(changes=changes),
                patch.object(
                    check_licenses,
                    "_go_mod_json",
                    side_effect=[
                        self.manifest,
                        {"Path": "github.com/aquasecurity/trivy", "Version": "v0.77.0"},
                        module,
                    ],
                ),
                self.assertRaisesRegex(ValueError, "scanner_identity"),
            ):
                check_licenses.check_scanner_prerequisites(self.root, now=self.start)

    def test_scanner_wrapper_refuses_expired_cached_or_cold_execution(self) -> None:
        wrapper = self.root / "tools/bin/trivy"
        wrapper.parent.mkdir(parents=True)
        wrapper.write_bytes((ROOT / "tools/bin/trivy").read_bytes())
        wrapper.chmod(0o700)
        (self.root / "Makefile").write_bytes((ROOT / "Makefile").read_bytes())
        for name in ("mise.toml", "mise.lock"):
            (self.root / name).write_bytes((ROOT / name).read_bytes())
        for name in ("go.mod", "go.sum"):
            (self.policy.parent / name).write_bytes((ROOT / "tools/trivy" / name).read_bytes())
        clock = self.root / "clock"
        clock.write_text(self.end.isoformat())
        checker = self.root / "check.py"
        crossing = self.root / "crossing"
        checker.write_text(
            "import sys\nfrom pathlib import Path\nfrom datetime import datetime\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from scripts.check_licenses import check_scanner_prerequisites\n"
            f"check_scanner_prerequisites(Path({str(ROOT)!r}), "
            f"now=datetime.fromisoformat(Path({str(clock)!r}).read_text()))\n"
            f"if Path({str(crossing)!r}).exists():\n"
            f"    Path({str(clock)!r}).write_text({self.end.isoformat()!r})\n"
        )
        mise = self.root / "bin/mise"
        mise.parent.mkdir()
        native_mise = shutil.which("mise")
        if native_mise is None:
            self.fail("The pinned mise launcher is unavailable")
        mise.write_text(
            '#!/bin/sh\ncase "$*" in\n*--scanner-prerequisites*) '
            f"exec '{sys.executable}' '{checker}';;\n"
            f'*) exec "{native_mise}" "$@";;\nesac\n'
        )
        mise.chmod(0o700)
        included = self.root / "included"
        untrusted = self.root / "untrusted.mk"
        untrusted.write_text(f"$(shell touch '{included}')\n")
        for cached in (False, True):
            binary = self.root / ".cache/bin/trivy"
            binary.parent.mkdir(parents=True, exist_ok=True)
            marker = self.root / "executed"
            if cached:
                binary.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
                binary.chmod(0o700)
            for flags in ("", "-i", "-t", "-n"):
                with self.subTest(cached=cached, flags=flags):
                    result = subprocess.run(
                        [str(wrapper), "version"],
                        env={
                            **os.environ,
                            "MAKEFLAGS": flags,
                            "GNUMAKEFLAGS": flags,
                            "MAKEFILES": str(untrusted),
                            "PATH": str(mise.parent) + os.pathsep + os.environ["PATH"],
                        },
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("scanner_acceptance_time", result.stderr)
                    self.assertFalse(marker.exists())
                    self.assertFalse(included.exists())
        environment = {**os.environ, "PATH": str(mise.parent) + os.pathsep + os.environ["PATH"]}
        clock.write_text(self.start.isoformat())
        crossing.touch()
        result = subprocess.run(
            [str(wrapper), "version"], env=environment, capture_output=True, text=True, check=False
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("scanner_acceptance_time", result.stderr)
        self.assertFalse(marker.exists())
        crossing.unlink()
        clock.write_text(self.start.isoformat())
        result = subprocess.run(
            [str(wrapper), "version"], env=environment, capture_output=True, text=True, check=False
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(marker.exists())


def _check_scanner_module_with_native_go(
    root: Path, mod_file: str, package: str
) -> list[check_licenses.Finding]:
    native_run = subprocess.run

    def scan(arguments: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if arguments[0] == str(root / "tools/bin/trivy"):
            return subprocess.CompletedProcess(
                arguments,
                0,
                json.dumps(
                    {
                        "Results": [
                            {
                                "Target": "go.mod",
                                "Licenses": [{"PkgName": package, "Name": "Apache-2.0"}],
                            }
                        ]
                    }
                ),
                "",
            )
        return cast(subprocess.CompletedProcess[str], native_run(arguments, **kwargs))

    with patch.object(subprocess, "run", side_effect=scan):
        _, findings = check_licenses.check_go_module(
            root,
            mod_file,
            [mod_file],
            check_licenses.load_allowlist(check_licenses.POLICY_PATH),
            EMPTY_EXCEPTIONS,
            download=False,
        )
    return findings


class AllowlistTest(unittest.TestCase):
    def test_a_scanner_exception_is_limited_to_the_scanner_and_the_version(self) -> None:
        allowed = check_licenses.load_allowlist(check_licenses.POLICY_PATH)
        exceptions = check_licenses.load_exceptions(ROOT / ".github/license-exceptions.json")
        for root, version, expected in (
            ("tools/trivy", "v2.25.0", True),
            ("tools/trivy", "v2.25.1", False),
            (".", "v2.25.0", False),
        ):
            accepted, _ = check_licenses.license_decision(
                "go",
                root,
                "github.com/hashicorp/hcl/v2",
                version,
                "MPL-2.0",
                allowed,
                exceptions,
                None,
            )
            self.assertEqual(accepted, expected)

    def test_missing_or_failed_repository_scanner_cannot_use_a_path_decoy(self) -> None:
        (ROOT / ".cache").mkdir(exist_ok=True)
        for failure in ("missing", "exit"):
            with (
                self.subTest(failure=failure),
                tempfile.TemporaryDirectory(dir=ROOT / ".cache") as directory,
            ):
                root = Path(directory)
                (root / "go.mod").write_text(
                    "module example.com/scanner-qualification\n\ngo 1.26\n"
                )
                (root / "fixture.go").write_text("package fixture\n")
                decoy = root / "bin/trivy"
                decoy.parent.mkdir()
                decoy.write_text("#!/bin/sh\nprintf '{\"Results\":[]}\\n'\n")
                decoy.chmod(0o700)
                if failure == "exit":
                    scanner = root / "tools/bin/trivy"
                    scanner.parent.mkdir(parents=True)
                    scanner.write_text("#!/bin/sh\nexit 7\n")
                    scanner.chmod(0o700)
                with patch.dict(
                    "os.environ",
                    {"PATH": str(decoy.parent) + os.pathsep + os.environ["PATH"]},
                ):
                    _, findings = check_licenses.check_go_module(
                        root,
                        "go.mod",
                        ["go.mod"],
                        check_licenses.load_allowlist(check_licenses.POLICY_PATH),
                        EMPTY_EXCEPTIONS,
                        download=False,
                    )
                self.assertEqual(len(findings), 1)
                self.assertEqual(
                    findings[0].reason,
                    "scanner_error:FileNotFoundError"
                    if failure == "missing"
                    else "scanner_error:trivy_exit_7",
                )

    def test_scanner_cannot_enter_product_through_a_module_replacement(self) -> None:
        scanner, replacement = "github.com/aquasecurity/trivy", "example.com/renamed-scanner"
        (ROOT / ".cache").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / ".cache") as directory:
            root = Path(directory)
            (root / "go.mod").write_text(
                "module example.com/fixture\n\ngo 1.26\n\n"
                f"require {scanner} v0.77.0\n\n"
                f"replace {scanner} => {replacement} v1.0.0\n"
            )
            (root / "fixture.go").write_text("package fixture\n")
            findings = _check_scanner_module_with_native_go(root, "go.mod", replacement)
        self.assertIn("guard_violation:scanner_shipping", [f.reason for f in findings])

    def test_scanner_module_is_confined_to_its_owner_even_with_permissive_license(self) -> None:
        package = "github.com/aquasecurity/trivy"
        (ROOT / ".cache").mkdir(exist_ok=True)
        for owner in (".", "packs", "tools", "tools/verifier", "tools/trivy"):
            with (
                self.subTest(owner=owner),
                tempfile.TemporaryDirectory(dir=ROOT / ".cache") as tmp,
            ):
                root = Path(tmp)
                mod = root / owner / "go.mod"
                mod.parent.mkdir(parents=True, exist_ok=True)
                mod.write_text(
                    f"module example.com/fixture\n\ngo 1.26\n\nrequire {package} v0.77.0\n"
                )
                (mod.parent / "fixture.go").write_text("package fixture\n")
                findings = _check_scanner_module_with_native_go(
                    root, mod.relative_to(root).as_posix(), package
                )
                self.assertEqual(
                    [f.reason for f in findings],
                    [] if owner == "tools/trivy" else ["guard_violation:scanner_shipping"],
                )

    def test_python_decisions_keep_selected_grants_and_scoped_approvals(self) -> None:
        decisions: list[dict[str, object]] = []
        exceptions = check_licenses.Exceptions(
            {},
            frozenset({("python", "uv.lock", "beta", "1", "MPL-2.0")}),
            frozenset(),
            frozenset(),
            frozenset(),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "uv.lock").write_text("""version = 1
[[package]]
name = "alpha"
version = "1"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "beta"
version = "1"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "gamma"
version = "1"
source = { registry = "https://pypi.org/simple" }
""")
            with patch.object(
                check_licenses,
                "local_python_metadata",
                return_value={
                    ("alpha", "1"): ("expr", "GPL-3.0-only OR MIT"),
                    ("beta", "1"): ("expr", "MPL-2.0"),
                    ("gamma", "1"): ("expr", "GPL-3.0-only"),
                },
            ):
                count, findings = check_licenses.check_python_sources(
                    root,
                    ["uv.lock"],
                    frozenset({"MIT"}),
                    exceptions,
                    fetch_metadata=False,
                    decisions=decisions,
                )
        self.assertEqual(count, 3)
        self.assertEqual([f.package for f in findings], ["gamma"])
        self.assertEqual(
            [(d["package"], d["selected_grant"], d["basis"]) for d in decisions],
            [
                ("alpha", "MIT", "allowlist"),
                ("beta", "MPL-2.0", "scoped_exception"),
                ("gamma", "", "unlisted"),
            ],
        )

    def test_go_scan_uses_the_maintained_scanner(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(check_licenses, "_go_resolved_modules", return_value=([], [])),
            patch.object(
                subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, '{"Results":[]}', ""),
            ) as scan,
        ):
            root = Path(directory)
            check_licenses.check_go_module(
                root, "go.mod", ["go.mod"], frozenset({"MIT"}), EMPTY_EXCEPTIONS, download=False
            )
        self.assertEqual(scan.call_args.args[0][0], str(root / "tools/bin/trivy"))

    def test_pinned_policy_loads_all_five_ratings(self) -> None:
        allowed = check_licenses.load_allowlist(
            ROOT / ".github/blue-oak-list.json",
            expected_sha256=check_licenses.POLICY_SHA256,
        )
        self.assertEqual(len(allowed), 225)
        for sample in ("BlueOak-1.0.0", "BSD-2-Clause-Patent", "MIT", "0BSD", "FSFAP"):
            self.assertIn(sample, allowed)
        for denied in ("MPL-2.0", "GPL-3.0-only", "LGPL-3.0-only", "CC-BY-4.0", "OFL-1.1"):
            self.assertNotIn(denied, allowed)

    def test_policy_digest_mismatch_fails_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "policy_digest_mismatch"):
            check_licenses.load_allowlist(
                ROOT / ".github/blue-oak-list.json",
                expected_sha256="0" * 64,
            )

    def test_duplicate_policy_id_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text(
                json.dumps(
                    {
                        "version": "1",
                        "ratings": [
                            {"name": "A", "licenses": [{"id": "MIT"}]},
                            {"name": "B", "licenses": [{"id": "MIT"}]},
                        ],
                    }
                )
            )
            with self.assertRaisesRegex(ValueError, "policy_duplicate_id"):
                check_licenses.load_allowlist(path)

    def test_invalid_policy_schemas_fail_closed(self) -> None:
        cases = [
            ([], "policy_schema_invalid"),
            ({"ratings": "bad"}, "policy_schema_invalid"),
            ({"ratings": ["bad"]}, "policy_rating_invalid"),
            ({"ratings": [{"licenses": "bad"}]}, "policy_rating_invalid"),
            ({"ratings": [{"licenses": ["bad"]}]}, "policy_entry_invalid"),
            ({"ratings": [{"licenses": [{"id": "  "}]}]}, "policy_id_invalid"),
            ({"ratings": [{"licenses": []}]}, "policy_empty"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            for payload, expected in cases:
                with self.subTest(expected=expected, payload=payload):
                    path.write_text(json.dumps(payload))
                    with self.assertRaisesRegex(ValueError, expected):
                        check_licenses.load_allowlist(path)

    def test_exceptions_missing_invalid_duplicate_and_wildcard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            self.assertEqual(check_licenses.load_exceptions(None), EMPTY_EXCEPTIONS)
            self.assertEqual(
                check_licenses.load_exceptions(tmp_path / "missing.json"), EMPTY_EXCEPTIONS
            )
            bad = tmp_path / "bad.json"
            bad.write_text(json.dumps({"schema": "wrong"}))
            with self.assertRaisesRegex(ValueError, "exceptions_schema_invalid"):
                check_licenses.load_exceptions(bad)

            dup = tmp_path / "dup.json"
            dup.write_text(
                json.dumps(
                    {
                        "schema": "autarchy.license-exceptions/v1",
                        "verified_spdx_overrides": [
                            {"ecosystem": "python", "package": "a", "version": "1", "spdx": "MIT"},
                            {"ecosystem": "python", "package": "a", "version": "1", "spdx": "ISC"},
                        ],
                    }
                )
            )
            with self.assertRaisesRegex(ValueError, "exceptions_duplicate_override"):
                check_licenses.load_exceptions(dup)

            wild = tmp_path / "wild.json"
            wild.write_text(
                json.dumps(
                    {
                        "schema": "autarchy.license-exceptions/v1",
                        "verified_spdx_overrides": [],
                        "scoped_exceptions": [
                            {
                                "ecosystem": "go",
                                "package": "example.com/ofl",
                                "version": "v1.0.0",
                                "license": "OFL-1.1",
                                "roots": ["*"],
                            }
                        ],
                    }
                )
            )
            exc = check_licenses.load_exceptions(wild)
            self.assertIn("example.com/ofl", exc.tools_only_go_packages)
            self.assertTrue(
                check_licenses._is_excepted(
                    exc, "go", "any", "example.com/ofl", "v1.0.0", "OFL-1.1"
                )
            )


class SpdxEvaluationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.allowed = frozenset({"Apache-2.0", "BSD-3-Clause", "MIT", "ISC"})

    def test_simple_allowed_and_unlisted(self) -> None:
        self.assertEqual(check_licenses.evaluate_spdx("MIT", self.allowed), (True, "ok"))
        self.assertEqual(check_licenses.evaluate_spdx("MPL-2.0", self.allowed), (False, "unlisted"))

    def test_and_requires_every_operand(self) -> None:
        self.assertEqual(
            check_licenses.evaluate_spdx("(Apache-2.0 AND BSD-3-Clause)", self.allowed),
            (True, "ok"),
        )
        self.assertEqual(
            check_licenses.evaluate_spdx("MIT AND MPL-2.0", self.allowed),
            (False, "unlisted"),
        )

    def test_or_accepts_one_allowed_operand(self) -> None:
        self.assertEqual(
            check_licenses.evaluate_spdx("GPL-3.0-only OR MIT", self.allowed),
            (True, "ok"),
        )
        self.assertEqual(
            check_licenses.evaluate_spdx("GPL-3.0-only OR MPL-2.0", self.allowed),
            (False, "unlisted"),
        )

    def test_with_requires_exact_exception_grant(self) -> None:
        self.assertEqual(
            check_licenses.evaluate_spdx("Apache-2.0 WITH LLVM-exception", self.allowed),
            (False, "unlisted"),
        )
        extended = self.allowed | {"Apache-2.0 WITH LLVM-exception"}
        self.assertEqual(
            check_licenses.evaluate_spdx("Apache-2.0 WITH LLVM-exception", extended),
            (True, "ok"),
        )

    def test_missing_malformed_and_legacy_fail_closed(self) -> None:
        for missing in ("", "   ", "UNKNOWN", "NOASSERTION", "NONE"):
            with self.subTest(value=missing):
                self.assertEqual(
                    check_licenses.evaluate_spdx(missing, self.allowed), (False, "missing")
                )
        for bad in (
            "MIT AND",
            "(MIT OR Apache-2.0",
            "Apache 2.0",
            "Dual License",
            "LicenseRef-custom",
        ):
            with self.subTest(value=bad):
                self.assertEqual(
                    check_licenses.evaluate_spdx(bad, self.allowed), (False, "invalid_expression")
                )


class EcosystemAndGuardTest(unittest.TestCase):
    def test_cargo_inventory_requires_locked_sources_and_approved_grants(self) -> None:
        manifest = "apps/test/Cargo.toml"
        lock = "apps/test/Cargo.lock"
        with patch.object(check_licenses, "tracked_files", return_value=[manifest]):
            self.assertEqual(
                check_licenses.check_manifest_coverage(ROOT)[0].reason,
                "incomplete_inventory:missing_lockfile",
            )
        registry = "registry+https://github.com/rust-lang/crates.io-index"
        packages: list[dict[str, Any]] = [
            {"id": "app", "name": "app", "source": None, "version": "1"},
            {
                "id": "good",
                "name": "good",
                "source": registry,
                "version": "1",
                "license": "MIT OR GPL-3.0-only",
            },
            {
                "id": "missing",
                "name": "missing",
                "source": registry,
                "version": "2",
                "license": None,
            },
            {
                "id": "bad",
                "name": "csv",
                "source": "git+https://example.org/csv#123",
                "version": "1.4.0",
                "license": "GPL-3.0-only",
            },
        ]
        data = {
            "packages": packages,
            "resolve": {"root": "app", "nodes": [{"id": p["id"]} for p in packages]},
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / manifest).parent.mkdir(parents=True)
            (root / manifest).write_text("[package]")
            (root / lock).write_text("version = 4")

            def check() -> dict[str, Any]:
                with (
                    patch.object(check_licenses, "tracked_files", return_value=[manifest, lock]),
                    patch.object(
                        subprocess,
                        "check_output",
                        return_value=json.dumps(data).encode(),
                    ) as cargo,
                ):
                    report = check_licenses.run_check(
                        root, check_licenses.POLICY_PATH, ecosystem="cargo"
                    )
                    self.assertIn("--locked", cargo.call_args.args[0])
                    return report

            report = check()
            self.assertEqual(report["checked"]["cargo"], 3)
            self.assertEqual(set(report["inputs"]), {manifest, lock})
            self.assertEqual({f["reason"] for f in report["findings"]}, {"missing", "unlisted"})
            self.assertEqual(report["decisions"][0]["selected_grant"], "MIT")
            self.assertIn("git+", report["decisions"][-1]["package"])
            packages.pop()
            with self.assertRaisesRegex(ValueError, "cargo_inventory"):
                check()

    def setUp(self) -> None:
        self.allowed = frozenset({"MIT", "Apache-2.0", "BSD-3-Clause"})

    def test_npm_lock_detects_missing_and_unlisted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock = root / "package-lock.json"
            lock.write_text(
                json.dumps(
                    {
                        "lockfileVersion": 3,
                        "packages": {
                            "": {},
                            "node_modules/ok": {"version": "1.0.0", "license": "MIT"},
                            "node_modules/missing": {"version": "2.0.0"},
                            "node_modules/bad": {"version": "3.0.0", "license": "MPL-2.0"},
                        },
                    }
                )
            )
            count, findings = check_licenses.check_npm_lock(
                root, "package-lock.json", self.allowed, EMPTY_EXCEPTIONS
            )
            self.assertEqual(count, 3)
            self.assertEqual(
                [(f.package, f.reason) for f in findings],
                [("node_modules/bad", "unlisted"), ("node_modules/missing", "missing")],
            )

    def test_python_requirements_flags_unpinned_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            req = root / "requirements.txt"
            req.write_text("# comment\nalpha==1.0.0 \\\n    --hash=sha256:abc\nbeta>=2.0\n")
            with patch.object(
                check_licenses,
                "local_python_metadata",
                return_value={("alpha", "1.0.0"): ("missing", "")},
            ):
                count, findings = check_licenses.check_python_sources(
                    root,
                    ["requirements.txt"],
                    self.allowed,
                    EMPTY_EXCEPTIONS,
                    fetch_metadata=False,
                )
            self.assertEqual(count, 1)
            self.assertEqual(
                [(f.package, f.reason) for f in findings],
                [("beta>=2.0", "incomplete_inventory:unpinned"), ("alpha", "missing")],
            )

    def test_requirements_follows_includes_and_rejects_bad_directives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "extra.txt").write_text("gamma==1.0.0\n")
            (root / "reqs.txt").write_text(
                "-r extra.txt\n"
                "--extra-index-url https://evil.example/simple\n"
                "forked @ https://evil.example/forked-1.0.whl\n"
            )
            pins, unpinned, guards = check_licenses._parse_requirements_file(root, "reqs.txt")
        self.assertEqual(pins, [("gamma", "1.0.0", check_licenses.PYPI_REGISTRY)])
        self.assertEqual(unpinned, [])
        self.assertEqual(
            [(f.package, f.reason) for f in guards],
            [
                ("--extra-index-url", "guard_violation:unsupported_directive"),
                ("forked", "guard_violation:non_pypi_source"),
            ],
        )

    def test_prefixed_requirements_and_manifest_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "deploy").mkdir()
            (root / "deploy/native-requirements.txt").write_text("alpha==1.0.0\n")
            (root / "sub").mkdir()
            (root / "sub/package.json").write_text("{}\n")
            (root / "sub/pyproject.toml").write_text("[project]\nname='x'\n")
            (root / "sub/requirements.in").write_text("alpha\n")
            with patch.object(
                check_licenses,
                "tracked_files",
                side_effect=lambda _r, *pats: [
                    "deploy/native-requirements.txt",
                    "sub/package.json",
                    "sub/pyproject.toml",
                    "sub/requirements.in",
                ],
            ):
                py_sources = check_licenses.discover_python_sources(root)
                missing = check_licenses.check_manifest_coverage(root)
        self.assertIn("deploy/native-requirements.txt", py_sources)
        self.assertEqual(
            [(f.root, f.reason) for f in missing],
            [
                ("sub/package.json", "incomplete_inventory:missing_lockfile"),
                ("sub/pyproject.toml", "incomplete_inventory:missing_lockfile"),
                ("sub/requirements.in", "incomplete_inventory:missing_lockfile"),
            ],
        )

    def test_go_resolved_modules_includes_transitive_graph_member(self) -> None:
        go_mod_json = {"Require": [{"Path": "example.com/direct", "Version": "v1.0.0"}]}
        graph_out = (
            "example.com/direct\tv1.0.0\t\n"
            "example.com/transitive\tv2.0.0\t\n"
            "github.com/autarchy-ai/example/packs\tv0.0.0\t./packs\t\n"
        )
        fake_graph = subprocess.CompletedProcess(args=[], returncode=0, stdout=graph_out, stderr="")
        with (
            patch.object(check_licenses, "_go_mod_json", return_value=go_mod_json),
            patch.object(subprocess, "run", return_value=fake_graph),
        ):
            resolved, _ = check_licenses._go_resolved_modules(Path("."), download=False)
        self.assertEqual(
            resolved,
            [("example.com/direct", "v1.0.0"), ("example.com/transitive", "v2.0.0")],
        )

    def test_go_module_fails_when_trivy_returns_no_results(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "go.mod").write_text("module example.com/test\n")
            fake_proc = subprocess.CompletedProcess(
                args=[], returncode=0, stdout='{"Results": []}', stderr=""
            )
            with (
                patch.object(
                    check_licenses,
                    "_go_resolved_modules",
                    return_value=([("example.com/dep", "v1.0.0")], []),
                ),
                patch.object(subprocess, "run", return_value=fake_proc),
            ):
                count, findings = check_licenses.check_go_module(
                    root, "go.mod", ["go.mod"], self.allowed, EMPTY_EXCEPTIONS, download=False
                )
            self.assertEqual(count, 1)
            self.assertEqual(findings[0].reason, "incomplete_inventory:no_trivy_results")

    def test_go_guards_block_tool_only_in_root_and_mpl_replace(self) -> None:
        exc = check_licenses.Exceptions(
            overrides={},
            scoped=frozenset(),
            wildcard=frozenset(),
            tools_only_go_packages=frozenset({"example.com/gpl-tool"}),
            mpl_go_packages=frozenset({"example.com/mpl-lib"}),
        )
        trivy_out = json.dumps(
            {
                "Results": [
                    {
                        "Target": "go.mod",
                        "Licenses": [
                            {"PkgName": "example.com/gpl-tool", "Name": "MIT"},
                            {"PkgName": "example.com/mpl-lib", "Name": "MIT"},
                        ],
                    }
                ]
            }
        )
        fake_proc = subprocess.CompletedProcess(args=[], returncode=0, stdout=trivy_out, stderr="")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "go.mod").write_text("module example.com/test\n")
            with (
                patch.object(
                    check_licenses,
                    "_go_resolved_modules",
                    return_value=(
                        [("example.com/gpl-tool", "v1.0.0"), ("example.com/mpl-lib", "v1.0.0")],
                        [("example.com/mpl-lib", "example.com/fork")],
                    ),
                ),
                patch.object(subprocess, "run", return_value=fake_proc),
            ):
                _, findings = check_licenses.check_go_module(
                    root, "go.mod", ["go.mod"], self.allowed, exc, download=False
                )
        self.assertEqual(
            [f.reason for f in findings],
            ["guard_violation:tool_only_module", "guard_violation:mpl_replace"],
        )

    def test_python_import_guards_block_forbidden_and_non_bsd_ansible(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "role/module_utils").mkdir(parents=True)
            (root / "role/module_utils/local_helper.py").write_text("X = 1\n")
            (root / "role/library").mkdir(parents=True)
            (root / "role/library/ok.py").write_text(
                "from ansible.module_utils.basic import AnsibleModule\n"
                "from ansible.module_utils.local_helper import X\n"
            )
            (root / "other").mkdir()
            (root / "other/bad.py").write_text(
                "import importlib\n"
                "importlib.import_module('psycopg')\n"
                "__import__('barman')\n"
                "from ansible.module_utils.local_helper import X\n"
                "from ansible.plugins.action import ActionBase\n"
            )
            findings = check_licenses.check_python_import_guards(
                root,
                [
                    "role/module_utils/local_helper.py",
                    "role/library/ok.py",
                    "other/bad.py",
                ],
            )
        self.assertEqual(
            sorted((f.package, f.reason) for f in findings),
            [
                ("ansible.module_utils.local_helper", "guard_violation:non_bsd_ansible_import"),
                ("ansible.plugins.action", "guard_violation:non_bsd_ansible_import"),
                ("barman", "guard_violation:forbidden_import"),
                ("psycopg", "guard_violation:forbidden_import"),
            ],
        )

    def test_uv_lock_guard_blocks_non_pypi_source_for_any_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / "uv.lock"
            lock.write_text(
                '[[package]]\nname = "certifi"\nversion = "2026.11.20"\n'
                'source = { git = "https://example.com/fork.git" }\n'
                '[[package]]\nname = "click"\nversion = "8.3.0"\n'
                'source = { url = "https://evil.example/click-8.3.0.whl" }\n'
            )
            pkgs, findings = check_licenses._parse_uv_lock(lock)
        self.assertEqual(pkgs, [])
        self.assertEqual(
            [(f.package, f.reason) for f in findings],
            [
                ("certifi", "guard_violation:non_pypi_source"),
                ("click", "guard_violation:non_pypi_source"),
            ],
        )

    def test_fetch_json_retries_transient_error_not_404(self) -> None:
        response = io.BytesIO(b'{"info": {"license_expression": "MIT"}}')
        with (
            patch.object(
                urllib.request,
                "urlopen",
                side_effect=[urllib.error.URLError("timeout"), response],
            ) as mock_open,
            patch.object(time, "sleep"),
        ):
            self.assertEqual(check_licenses._fetch_pypi_metadata("demo", "1.0.0"), ("expr", "MIT"))
            self.assertEqual(mock_open.call_count, 2)

        with (
            patch.object(
                urllib.request,
                "urlopen",
                side_effect=urllib.error.HTTPError(
                    "https://x", 404, "not found", email.message.Message(), None
                ),
            ) as mock_404,
            patch.object(time, "sleep"),
        ):
            self.assertEqual(
                check_licenses._fetch_pypi_metadata("demo", "1.0.0"), ("missing", "http_404")
            )
            self.assertEqual(mock_404.call_count, 1)

    def test_pnpm_project_flags_uninstalled_lockfile_packages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pnpm-lock.yaml").write_text(
                "lockfileVersion: '9.0'\n"
                "importers:\n  '.': {}\n"
                "packages:\n"
                "  '@pnpm/exe@12.0.0': {}\n"
                "---\n"
                "lockfileVersion: '9.0'\n"
                "importers:\n  '.':\n    dependencies: {}\n"
                "packages:\n"
                "  ok@1.0.0: {}\n"
                "  opt-darwin@1.0.0: {}\n"
            )
            fake_proc = subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout=json.dumps({"MIT": [{"name": "ok", "versions": ["1.0.0"]}]}),
                stderr="",
            )
            with patch.object(subprocess, "run", return_value=fake_proc):
                count, findings = check_licenses.check_pnpm_project(
                    root, "pnpm-lock.yaml", self.allowed, EMPTY_EXCEPTIONS, fetch_metadata=False
                )
            self.assertEqual(count, 2)
            self.assertEqual([(f.package, f.reason) for f in findings], [("opt-darwin", "missing")])

    def test_discovery_helpers_use_git_ls_files(self) -> None:
        with patch.object(
            subprocess, "check_output", return_value=b"go.mod\x00tools/go.mod\x00"
        ) as mock_git:
            self.assertEqual(check_licenses.discover_go_modules(ROOT), ["go.mod", "tools/go.mod"])
            mock_git.assert_called_once()
        with patch.object(
            check_licenses,
            "tracked_files",
            side_effect=[["console/pnpm-lock.yaml"], ["sub/package-lock.json"]],
        ):
            self.assertEqual(
                check_licenses.discover_js_projects(ROOT),
                (["console/pnpm-lock.yaml"], ["sub/package-lock.json"]),
            )

    def test_go_mod_json_replacements_and_skip_dirs(self) -> None:
        mod_json = json.dumps({"Require": []})
        fake_ok = subprocess.CompletedProcess(args=[], returncode=0, stdout=mod_json, stderr="")
        with patch.object(subprocess, "run", return_value=fake_ok) as mock_run:
            self.assertEqual(check_licenses._go_mod_json(Path("."), download=True), {"Require": []})
            self.assertEqual(mock_run.call_count, 2)

        data = {
            "Replace": [
                {"Old": {"Path": ""}, "New": {"Path": "./ignored"}},
                {"Old": {"Path": "example.com/local"}, "New": {"Path": "./local"}},
                {
                    "Old": {"Path": "example.com/old"},
                    "New": {"Path": "example.com/new", "Version": "v2.0.0"},
                },
            ],
            "Require": [
                {"Path": "example.com/local", "Version": "v0.0.0"},
                {"Path": "example.com/old", "Version": "v1.0.0"},
                {"Path": "example.com/plain", "Version": "v1.2.3"},
            ],
        }
        graph_out = "\n".join(
            [
                "",
                "bad-line-no-tab",
                "example.com/replaced\tv1.0.0\t./local\t",
                "example.com/remote\tv1.0.0\texample.com/fork\tv1.0.1",
            ]
        )
        fake_graph = subprocess.CompletedProcess(args=[], returncode=0, stdout=graph_out, stderr="")
        with (
            patch.object(check_licenses, "_go_mod_json", return_value=data),
            patch.object(subprocess, "run", return_value=fake_graph),
        ):
            resolved, replaced = check_licenses._go_resolved_modules(Path("."), download=False)
        self.assertEqual(
            resolved,
            [
                ("example.com/fork", "v1.0.1"),
                ("example.com/new", "v2.0.0"),
                ("example.com/plain", "v1.2.3"),
            ],
        )
        self.assertEqual(
            replaced,
            [("example.com/local", "./local"), ("example.com/old", "example.com/new")],
        )

        root_skips = check_licenses._go_skip_dirs("go.mod", ["go.mod", "tools/go.mod"])
        self.assertIn("tools", root_skips)
        self.assertIn(".claude/worktrees", root_skips)
        self.assertIn("uv.lock", root_skips)
        nested_skips = check_licenses._go_skip_dirs(
            "tools/go.mod", ["go.mod", "tools/go.mod", "tools/sub/go.mod"]
        )
        self.assertEqual(nested_skips, ["--skip-dirs", "sub"])

    def test_guards_see_each_replacement_of_one_module(self) -> None:
        data = {
            "Replace": [
                {
                    "Old": {"Path": "example.com/old", "Version": old},
                    "New": {"Path": new, "Version": "v2.0.0"},
                }
                for old, new in (("v1.0.0", "example.com/first"), ("v1.1.0", "example.com/second"))
            ]
        }
        graph = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
        with (
            patch.object(check_licenses, "_go_mod_json", return_value=data),
            patch.object(subprocess, "run", return_value=graph),
        ):
            _, replaced = check_licenses._go_resolved_modules(Path("."), download=False)
        self.assertEqual(
            replaced,
            [("example.com/old", "example.com/first"), ("example.com/old", "example.com/second")],
        )

    def test_go_module_errors_overrides_missing_and_trivy_only(self) -> None:
        exc = check_licenses.Exceptions(
            overrides={
                ("go", "example.com/ovr-ok", "v1.0.0"): "MIT",
                ("go", "example.com/ovr-bad", "v1.0.0"): "MPL-2.0",
                ("go", "example.com/ovr-exc", "v1.0.0"): "MPL-2.0",
            },
            scoped=frozenset({("go", ".", "example.com/ovr-exc", "v1.0.0", "MPL-2.0")}),
            wildcard=frozenset(),
            tools_only_go_packages=frozenset(),
            mpl_go_packages=frozenset(),
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "go.mod").write_text("module example.com/test\n")

            with patch.object(check_licenses, "_go_resolved_modules", side_effect=OSError("no go")):
                count, findings = check_licenses.check_go_module(
                    root, "go.mod", ["go.mod"], self.allowed, exc, download=False
                )
            self.assertEqual((count, findings[0].reason), (0, "scanner_error:OSError"))

            with (
                patch.object(
                    check_licenses,
                    "_go_resolved_modules",
                    return_value=([("example.com/a", "v1.0.0")], []),
                ),
                patch.object(
                    subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 2, "", "boom"),
                ),
            ):
                _, findings = check_licenses.check_go_module(
                    root, "go.mod", ["go.mod"], self.allowed, exc, download=False
                )
            self.assertEqual(findings[0].reason, "scanner_error:trivy_exit_2")

            with (
                patch.object(
                    check_licenses,
                    "_go_resolved_modules",
                    return_value=([("example.com/a", "v1.0.0")], []),
                ),
                patch.object(
                    subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, "{bad json", ""),
                ),
            ):
                _, findings = check_licenses.check_go_module(
                    root, "go.mod", ["go.mod"], self.allowed, exc, download=False
                )
            self.assertEqual(findings[0].reason, "scanner_error:JSONDecodeError")

            trivy_out = json.dumps(
                {
                    "Results": [
                        {
                            "Target": "package-lock.json",
                            "Licenses": [{"PkgName": "skip", "Name": "GPL-3.0-only"}],
                        },
                        {
                            "Target": "go.mod",
                            "Licenses": [
                                {"PkgName": "", "Name": "MIT"},
                                {"PkgName": "example.com/obs-ok", "Name": "MIT"},
                                {"PkgName": "example.com/obs-bad", "Name": "MPL-2.0"},
                                {"PkgName": "example.com/extra-ok", "Name": "MIT"},
                                {"PkgName": "example.com/extra-bad", "Name": "GPL-3.0-only"},
                            ],
                        },
                    ]
                }
            )
            resolved = [
                ("example.com/ovr-ok", "v1.0.0"),
                ("example.com/ovr-bad", "v1.0.0"),
                ("example.com/ovr-exc", "v1.0.0"),
                ("example.com/missing", "v1.0.0"),
                ("example.com/obs-ok", "v1.0.0"),
                ("example.com/obs-bad", "v1.0.0"),
            ]
            with (
                patch.object(check_licenses, "_go_resolved_modules", return_value=(resolved, [])),
                patch.object(
                    subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, trivy_out, ""),
                ),
            ):
                _, findings = check_licenses.check_go_module(
                    root, "go.mod", ["go.mod"], self.allowed, exc, download=False
                )
        self.assertEqual(
            [(f.package, f.version, f.reason) for f in findings],
            [
                ("example.com/ovr-bad", "v1.0.0", "unlisted"),
                ("example.com/missing", "v1.0.0", "missing"),
                ("example.com/obs-bad", "v1.0.0", "unlisted"),
                ("example.com/extra-bad", "trivy-only", "unlisted"),
            ],
        )

    def test_fetch_retries_500_exhausted_and_npm_variants(self) -> None:
        http_500 = urllib.error.HTTPError("https://x", 500, "err", email.message.Message(), None)
        ok_body = io.BytesIO(b'{"license": {"type": "Apache-2.0"}}')
        with (
            patch.object(urllib.request, "urlopen", side_effect=[http_500, ok_body]),
            patch.object(time, "sleep"),
        ):
            self.assertEqual(check_licenses._fetch_npm_license("@scope/pkg", "1.0.0"), "Apache-2.0")

        with (
            patch.object(urllib.request, "urlopen", return_value=io.BytesIO(b'{"license": "MIT"}')),
        ):
            self.assertEqual(check_licenses._fetch_npm_license("pkg", "1.0.0"), "MIT")

        with (
            patch.object(urllib.request, "urlopen", return_value=io.BytesIO(b'{"license": 42}')),
        ):
            self.assertIsNone(check_licenses._fetch_npm_license("pkg", "1.0.0"))

        with (
            patch.object(urllib.request, "urlopen", return_value=io.BytesIO(b"[]")),
        ):
            self.assertIsNone(check_licenses._fetch_npm_license("pkg", "1.0.0"))

        with (
            patch.object(urllib.request, "urlopen", side_effect=urllib.error.URLError("down")),
            patch.object(time, "sleep"),
        ):
            self.assertIsNone(check_licenses._fetch_json_with_retry("https://x", max_attempts=2))
            self.assertEqual(
                check_licenses._fetch_pypi_metadata("demo", "1.0.0"), ("missing", "fetch_error")
            )

        with patch.object(
            urllib.request,
            "urlopen",
            side_effect=urllib.error.HTTPError(
                "https://x", 404, "missing", email.message.Message(), None
            ),
        ):
            self.assertIsNone(check_licenses._fetch_npm_license("pkg", "1.0.0"))

        with patch.object(check_licenses, "_fetch_json_with_retry", return_value=[]):
            self.assertEqual(check_licenses._fetch_pypi_metadata("demo", "1.0.0"), ("missing", ""))
        with patch.object(
            check_licenses,
            "_fetch_json_with_retry",
            return_value={"info": {"license": "Apache 2.0"}},
        ):
            self.assertEqual(
                check_licenses._fetch_pypi_metadata("demo", "1.0.0"), ("legacy", "Apache 2.0")
            )
        with patch.object(
            check_licenses,
            "_fetch_json_with_retry",
            return_value={"info": {"classifiers": ["License :: OSI Approved :: MIT License"]}},
        ):
            self.assertEqual(
                check_licenses._fetch_pypi_metadata("demo", "1.0.0"),
                ("classifier", "MIT License"),
            )
        with patch.object(
            check_licenses, "_fetch_json_with_retry", return_value={"info": {"license": "UNKNOWN"}}
        ):
            self.assertEqual(check_licenses._fetch_pypi_metadata("demo", "1.0.0"), ("missing", ""))

    def test_pnpm_errors_non_registry_and_fetched_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Missing lockfile
            count, findings = check_licenses.check_pnpm_project(
                root, "pnpm-lock.yaml", self.allowed, EMPTY_EXCEPTIONS, fetch_metadata=False
            )
            self.assertEqual((count, findings[0].reason), (0, "scanner_error:FileNotFoundError"))

            lock = root / "pnpm-lock.yaml"
            lock.write_text("---\n")
            count, findings = check_licenses.check_pnpm_project(
                root, "pnpm-lock.yaml", self.allowed, EMPTY_EXCEPTIONS, fetch_metadata=False
            )
            self.assertEqual((count, findings[0].reason), (0, "scanner_error:ValueError"))

            lock.write_text("lockfileVersion: '9.0'\npackages: {}\n")
            count, findings = check_licenses.check_pnpm_project(
                root, "pnpm-lock.yaml", self.allowed, EMPTY_EXCEPTIONS, fetch_metadata=False
            )
            self.assertEqual(
                (count, findings[0].reason), (0, "incomplete_inventory:empty_lockfile")
            )

            lock.write_text(
                "lockfileVersion: '9.0'\n"
                "packages:\n"
                "  no-at-sign: {}\n"
                "  gitpkg@1.0.0:\n"
                "    resolution: { tarball: https://evil.example/gitpkg.tgz }\n"
                "  ok@1.0.0: {}\n"
                "  bad@1.0.0: {}\n"
                "  fetched-ok@1.0.0: {}\n"
                "  fetched-bad@1.0.0: {}\n"
                "  fetched-exc@1.0.0: {}\n"
            )
            with patch.object(
                subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "err")
            ):
                _, findings = check_licenses.check_pnpm_project(
                    root, "pnpm-lock.yaml", self.allowed, EMPTY_EXCEPTIONS, fetch_metadata=False
                )
            self.assertEqual(findings[0].reason, "scanner_error:pnpm_exit_1")

            with patch.object(
                subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "{bad", "")
            ):
                _, findings = check_licenses.check_pnpm_project(
                    root, "pnpm-lock.yaml", self.allowed, EMPTY_EXCEPTIONS, fetch_metadata=False
                )
            self.assertEqual(findings[0].reason, "scanner_error:JSONDecodeError")

            with patch.object(
                subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "{}", "")
            ):
                _, findings = check_licenses.check_pnpm_project(
                    root, "pnpm-lock.yaml", self.allowed, EMPTY_EXCEPTIONS, fetch_metadata=False
                )
            self.assertEqual(findings[0].reason, "incomplete_inventory:no_pnpm_results")

            pnpm_out = json.dumps(
                {
                    "bad-shape": "not-a-list",
                    "MIT": ["not-a-dict", {"name": "ok", "versions": ["1.0.0"]}],
                    "MPL-2.0": [{"name": "bad", "versions": ["1.0.0"]}],
                }
            )
            exc = check_licenses.Exceptions(
                overrides={},
                scoped=frozenset({("js", ".", "fetched-exc", "1.0.0", "MPL-2.0")}),
                wildcard=frozenset(),
                tools_only_go_packages=frozenset(),
                mpl_go_packages=frozenset(),
            )
            with (
                patch.object(
                    subprocess, "run", return_value=subprocess.CompletedProcess([], 0, pnpm_out, "")
                ),
                patch.object(
                    check_licenses,
                    "_fetch_npm_license",
                    side_effect=lambda name, _ver: "MIT" if name == "fetched-ok" else "MPL-2.0",
                ),
            ):
                count, findings = check_licenses.check_pnpm_project(
                    root, "pnpm-lock.yaml", self.allowed, exc, fetch_metadata=True
                )
        self.assertEqual(count, 6)
        self.assertEqual(
            [(f.package, f.reason) for f in findings],
            [
                ("bad", "unlisted"),
                ("fetched-bad", "unlisted"),
                ("gitpkg", "guard_violation:non_registry_source"),
            ],
        )

    def test_npm_lock_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, findings = check_licenses.check_npm_lock(
                root, "missing.json", self.allowed, EMPTY_EXCEPTIONS
            )
            self.assertEqual(findings[0].reason, "scanner_error:FileNotFoundError")

            lock = root / "package-lock.json"
            lock.write_text(json.dumps({"lockfileVersion": 1, "packages": {}}))
            _, findings = check_licenses.check_npm_lock(
                root, "package-lock.json", self.allowed, EMPTY_EXCEPTIONS
            )
            self.assertEqual(findings[0].reason, "scanner_error:unsupported_lockfile")

            lock.write_text(json.dumps({"lockfileVersion": 3, "packages": {"": {}}}))
            _, findings = check_licenses.check_npm_lock(
                root, "package-lock.json", self.allowed, EMPTY_EXCEPTIONS
            )
            self.assertEqual(findings[0].reason, "incomplete_inventory:empty_lockfile")

    def test_python_sources_requirements_and_uv_lock_edges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "outside.txt").write_text("x==1.0.0\n")
            (root / "cycle.txt").write_text(
                "-r cycle.txt\n-r missing.txt\n--require-hashes\n--no-deps\nalpha==1.0.0 \\\n"
            )
            pins, unpinned, guards = check_licenses._parse_requirements_file(root, "cycle.txt")
            self.assertEqual(pins, [("alpha", "1.0.0", check_licenses.PYPI_REGISTRY)])
            self.assertEqual(unpinned, [])
            self.assertEqual(
                [(f.package, f.reason) for f in guards],
                [
                    ("missing.txt", "guard_violation:unsupported_include"),
                    ("--no-deps", "guard_violation:unsupported_directive"),
                ],
            )
            escape_pins, _, escape_guards = check_licenses._parse_requirements_file(
                root, "../outside.txt"
            )
            self.assertEqual(escape_pins, [])
            self.assertEqual(escape_guards[0].reason, "guard_violation:path_escape")

            lock = root / "uv.lock"
            lock.write_text(
                '["bad"]\n'
                '[[package]]\nname = "self"\nversion = "0.1.0"\n'
                'source = { virtual = "." }\n'
                '[[package]]\nname = "ok"\nversion = "1.0.0"\n'
                f'source = {{ registry = "{check_licenses.PYPI_REGISTRY}" }}\n'
                '[[package]]\nname = "nosrc"\nversion = "1.0.0"\n'
            )
            pkgs, uv_guards = check_licenses._parse_uv_lock(lock)
            self.assertEqual(pkgs, [("ok", "1.0.0", check_licenses.PYPI_REGISTRY)])
            self.assertEqual(
                [(f.package, f.license, f.reason) for f in uv_guards],
                [("nosrc", "missing_source", "guard_violation:non_pypi_source")],
            )

            empty = root / "empty.txt"
            empty.write_text("# only comments\n")
            missing_req = root / "nope.txt"
            cases_req = root / "cases.txt"
            cases_req.write_text(
                "ovr-ok==1.0.0\n"
                "ovr-bad==1.0.0\n"
                "ovr-exc==1.0.0\n"
                "exc-meta==1.0.0\n"
                "cls-pkg==1.0.0\n"
                "bad-pkg==1.0.0\n"
                "ok-pkg==1.0.0\n"
                "fetched-pkg==1.0.0\n"
            )
            exc = check_licenses.Exceptions(
                overrides={
                    ("python", "ovr-ok", "1.0.0"): "MIT",
                    ("python", "ovr-bad", "1.0.0"): "MPL-2.0",
                    ("python", "ovr-exc", "1.0.0"): "MPL-2.0",
                },
                scoped=frozenset(
                    {
                        ("python", "cases.txt", "ovr-exc", "1.0.0", "MPL-2.0"),
                        ("python", "cases.txt", "exc-meta", "1.0.0", "MPL-2.0"),
                    }
                ),
                wildcard=frozenset(),
                tools_only_go_packages=frozenset(),
                mpl_go_packages=frozenset(),
            )
            local = {
                ("exc-meta", "1.0.0"): ("expr", "MPL-2.0"),
                ("cls-pkg", "1.0.0"): ("classifier", "MIT License"),
                ("bad-pkg", "1.0.0"): ("expr", "MPL-2.0"),
                ("ok-pkg", "1.0.0"): ("expr", "MIT"),
            }
            with (
                patch.object(check_licenses, "local_python_metadata", return_value=local),
                patch.object(check_licenses, "_fetch_pypi_metadata", return_value=("expr", "MIT")),
            ):
                count, findings = check_licenses.check_python_sources(
                    root,
                    ["nope.txt", "empty.txt", "uv.lock", "cases.txt"],
                    self.allowed,
                    exc,
                    fetch_metadata=True,
                )
            self.assertEqual(count, 9)
            self.assertEqual(
                [(f.root, f.package, f.reason) for f in findings],
                [
                    ("nope.txt", "nope.txt", "scanner_error:FileNotFoundError"),
                    ("empty.txt", "empty.txt", "incomplete_inventory:empty_file"),
                    ("uv.lock", "nosrc", "guard_violation:non_pypi_source"),
                    ("cases.txt", "ovr-bad", "unlisted"),
                    ("cases.txt", "cls-pkg", "unsupported_metadata"),
                    ("cases.txt", "bad-pkg", "unlisted"),
                ],
            )
            self.assertFalse(missing_req.exists())

    def test_import_guards_skip_tests_syntax_and_handle_dynamic_variants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "test_skip.py").write_text("import psycopg\n")
            (root / "broken.py").write_text("def nope(:\n")
            (root / "mod.py").write_text(
                "import ansible\n"
                "import importlib.util\n"
                "x = 'psycopg'\n"
                "importlib.util.spec_from_file_location('barman', 'barman.py')\n"
                "importlib.import_module(x)\n"
                "importlib.import_module()\n"
            )
            findings = check_licenses.check_python_import_guards(
                root, ["test_skip.py", "missing.py", "broken.py", "mod.py"]
            )
        self.assertEqual(
            sorted((f.package, f.reason) for f in findings),
            [
                ("ansible", "guard_violation:non_bsd_ansible_import"),
                ("barman", "guard_violation:forbidden_import"),
            ],
        )

    def test_run_check_print_and_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            policy = root / "policy.json"
            policy.write_text(json.dumps({"ratings": [{"licenses": [{"id": "MIT"}]}]}))
            exc_file = root / "exceptions.json"
            exc_file.write_text(
                json.dumps(
                    {
                        "schema": "autarchy.license-exceptions/v1",
                        "verified_spdx_overrides": [],
                        "scoped_exceptions": [],
                    }
                )
            )
            with (
                patch.object(check_licenses, "check_python_import_guards", return_value=[]),
                patch.object(check_licenses, "check_manifest_coverage", return_value=[]),
            ):
                out = io.StringIO()
                with redirect_stdout(out):
                    rc = check_licenses.main(
                        ["--root", str(root), "--policy", str(policy), "--guards-only"]
                    )
                self.assertEqual(rc, 0)
                self.assertIn("Checked go=0 js=0 python=0", out.getvalue())

            with (
                patch.object(check_licenses, "tracked_files", return_value=[]),
                patch.object(check_licenses, "discover_go_modules", return_value=["go.mod"]),
                patch.object(check_licenses, "check_go_module", return_value=(1, [])),
                patch.object(
                    check_licenses,
                    "discover_js_projects",
                    return_value=(["pnpm-lock.yaml"], ["package-lock.json"]),
                ),
                patch.object(check_licenses, "check_pnpm_project", return_value=(1, [])),
                patch.object(check_licenses, "check_npm_lock", return_value=(1, [])),
                patch.object(check_licenses, "discover_python_sources", return_value=["uv.lock"]),
                patch.object(
                    check_licenses,
                    "check_python_sources",
                    return_value=(
                        1,
                        [
                            check_licenses.Finding(
                                "python", "uv.lock", "bad", "1.0.0", "MPL-2.0", "unlisted"
                            )
                        ],
                    ),
                ),
                patch.object(check_licenses, "check_python_import_guards", return_value=[]),
                patch.object(check_licenses, "check_manifest_coverage", return_value=[]),
            ):
                out_json = io.StringIO()
                with redirect_stdout(out_json):
                    rc = check_licenses.main(
                        [
                            "--root",
                            str(root),
                            "--policy",
                            str(policy),
                            "--exceptions",
                            str(exc_file),
                            "--format",
                            "json",
                        ]
                    )
                self.assertEqual(rc, 1)
                self.assertEqual(json.loads(out_json.getvalue())["finding_count"], 1)

                err = io.StringIO()
                with redirect_stderr(err):
                    rc_txt = check_licenses.main(
                        [
                            "--root",
                            str(root),
                            "--policy",
                            str(policy),
                            "--exceptions",
                            str(exc_file),
                        ]
                    )
                self.assertEqual(rc_txt, 1)
                self.assertIn("python unlisted: bad@1.0.0 [MPL-2.0] (uv.lock)", err.getvalue())

            err2 = io.StringIO()
            with redirect_stderr(err2):
                rc_err = check_licenses.main(
                    ["--root", str(root), "--policy", str(root / "missing.json")]
                )
            self.assertEqual(rc_err, 2)
            self.assertIn("license_check_error:", err2.getvalue())

    def test_local_python_metadata_variants(self) -> None:
        class FakeMeta:
            def __init__(self, data: dict[str, str], classifiers: list[str] | None = None) -> None:
                self._data = data
                self._classifiers = classifiers or []

            def get(self, key: str) -> str | None:
                return self._data.get(key)

            def get_all(self, key: str, default: list[str] | None = None) -> list[str]:
                return self._classifiers if key == "Classifier" else (default or [])

        class FakeDist:
            def __init__(self, version: str, meta: FakeMeta) -> None:
                self.version = version
                self.metadata = meta

        fake_dists = [
            FakeDist("1.0.0", FakeMeta({})),
            FakeDist("1.0.0", FakeMeta({"Name": "Expr_Pkg", "License-Expression": "MIT"})),
            FakeDist("1.0.0", FakeMeta({"Name": "Leg.Pkg", "License": "Apache 2.0"})),
            FakeDist(
                "1.0.0",
                FakeMeta(
                    {"Name": "Cls-Pkg", "License": "UNKNOWN"},
                    ["License :: OSI Approved :: MIT License"],
                ),
            ),
            FakeDist("1.0.0", FakeMeta({"Name": "Miss-Pkg"})),
        ]
        with patch.object(importlib.metadata, "distributions", return_value=fake_dists):
            meta = check_licenses.local_python_metadata()
        self.assertEqual(
            meta,
            {
                ("expr-pkg", "1.0.0"): ("expr", "MIT"),
                ("leg-pkg", "1.0.0"): ("legacy", "Apache 2.0"),
                ("cls-pkg", "1.0.0"): ("classifier", "MIT License"),
                ("miss-pkg", "1.0.0"): ("missing", ""),
            },
        )


if __name__ == "__main__":
    unittest.main()

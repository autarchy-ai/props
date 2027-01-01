"""Check how the local Makefile targets handle the names in FILES."""

from __future__ import annotations

import itertools
import os
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {"lint": "py", "typecheck": "py", "vale-lint": "md"}
TOOLS = {
    "lint": ["ruff check", "ruff format --check"],
    "typecheck": ["mypy"],
    "vale-lint": ["python scripts/check_docs.py --prose"],
}


class FileNamesTest(unittest.TestCase):
    def run_target(
        self, target: str, names: list[str], *, environment: bool = False
    ) -> tuple[int, list[list[str]], bool]:
        """Run a target with a recorder in place of mise. Report whether a marker file appeared."""
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for name in names:
                (directory / name).parent.mkdir(parents=True, exist_ok=True)
                (directory / name).touch()
            log = directory / "log"
            recorder = directory / "mise"
            recorder.write_text(f'#!/bin/bash\nprintf "%q " "$@" >> {log}\necho >> {log}\n')
            recorder.chmod(0o755)
            value = f"FILES={' '.join(names)}"
            command = ["make", "-f", str(ROOT / "Makefile"), target, f"MISE={recorder}"]
            result = subprocess.run(
                command if environment else [*command, value],
                cwd=directory,
                env={**os.environ, **({"FILES": value[6:]} if environment else {})},
                capture_output=True,
                check=False,
            )
            calls = log.read_text().splitlines() if log.exists() else []
            return (
                result.returncode,
                [shlex.split(call) for call in calls],
                (directory / "INJECTED").exists(),
            )

    def test_a_command_or_an_option_in_a_file_name_does_not_run(self) -> None:
        for target, suffix in TARGETS.items():
            for name in (
                "a;touch${IFS}INJECTED;",
                "a;touch$${IFS}INJECTED;",
                "a;touch\tINJECTED;",
                "$(touch${IFS}INJECTED)",
                "`touch\tINJECTED`",
                "$(shell touch INJECTED)",
                "a&",
                "a\nb",
                "-example",
            ):
                for environment in (False, True):
                    with self.subTest(target=target, name=name, environment=environment):
                        status, calls, injected = self.run_target(
                            target, [f"{name}.{suffix}"], environment=environment
                        )
                        self.assertFalse(injected)
                        self.assertNotEqual(status, 0)
                        self.assertEqual(calls, [])

    def test_several_file_names_reach_each_tool(self) -> None:
        for target, suffix in TARGETS.items():
            names = [f"docs/adr/2026-12-29-a.{suffix}", f"b_c.{suffix}"]
            for environment in (False, True):
                with self.subTest(target=target, environment=environment):
                    status, calls, _ = self.run_target(target, names, environment=environment)
                    self.assertEqual(status, 0)
                    prefix = "exec -- uv run --locked --no-build".split()
                    expected = [[*prefix, *tool.split(), *names] for tool in TOOLS[target]]
                    self.assertEqual(calls, expected)


class SelectorsTest(unittest.TestCase):
    def test_a_make_function_in_a_selector_does_not_run(self) -> None:
        for target, name, environment in itertools.product(
            ("test", "go-test"), ("TEST", "PKG"), (False, True)
        ):
            with (
                self.subTest(target=target, name=name, environment=environment),
                tempfile.TemporaryDirectory() as directory,
            ):
                value = "$(shell touch INJECTED)"
                command = ["make", "-f", str(ROOT / "Makefile"), target, "MISE=true"]
                subprocess.run(
                    command if environment else [*command, f"{name}={value}"],
                    cwd=directory,
                    env={**os.environ, **({name: value} if environment else {})},
                    capture_output=True,
                    check=False,
                )
                self.assertFalse((Path(directory) / "INJECTED").exists())


if __name__ == "__main__":
    unittest.main()

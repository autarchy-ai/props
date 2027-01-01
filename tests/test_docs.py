"""Verify documentation structure and real Vale diagnostics."""

import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mkdocs.config.defaults import MkDocsConfig
from mkdocs.exceptions import PluginError
from mkdocs.plugins import PluginCollection
from mkdocs.structure.files import File, Files
from mkdocs.structure.pages import Page

from scripts import check_docs, docs_hooks
from scripts.check_docs import ROOT, check_structure


class DocumentStructureTest(unittest.TestCase):
    def test_file_names_have_no_sequence_number(self) -> None:
        for name, valid in (
            ("index.md", True),
            ("repository-setup.md", True),
            ("guides/add-lane.md", True),
            ("adr/2026-12-29-releases.md", True),
            ("07-guide.md", False),
            ("Guide.md", False),
            ("adr/40-adr-0001-releases.md", False),
            ("adr/releases.md", False),
        ):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                path = root / "docs" / name
                path.parent.mkdir(parents=True)
                path.write_text("# Guide\n")
                (root / "mkdocs.yml").write_text("site_name: Test\n")
                findings = check_docs.check_repository(root)
                self.assertEqual(any("DOC_FILENAME" in item for item in findings), not valid)

    def test_a_list_of_documents_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docs").mkdir()
            (root / "docs/guide.md").write_text("# Guide\n")
            (root / "mkdocs.yml").write_text("site_name: Test\n")
            self.assertEqual(check_docs.check_repository(root), [])
            (root / "mkdocs.yml").write_text("nav:\n  - guide.md\n")
            self.assertIn("DOC_NAV", check_docs.check_repository(root)[0])

    def test_mkdocs_finds_a_new_document_without_a_list(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docs/adr").mkdir(parents=True)
            (root / "docs/index.md").write_text("# Home\n")
            (root / "docs/adr/2026-12-29-new.md").write_text("# New decision\n")
            (root / "mkdocs.yml").write_text(
                "site_name: Test\nuse_directory_urls: false\ntheme: readthedocs\n"
            )
            subprocess.run(
                [sys.executable, "-m", "mkdocs", "build", "--strict", "-q"], cwd=root, check=True
            )
            home = (root / "site/index.html").read_text()
        self.assertRegex(home, r'href="adr/2026-12-29-new\.html">New decision<')

    def test_headings_tables_figures_and_procedures(self) -> None:
        source = """# Deployment

## Scope

**Table 1: Services**

| Service | Owner |
| --- | --- |
| API | Product |

### Setup

**Procedure 1: Start the service**

1. Start the service.
2. Check its status.

**Figure 1: Services**

```mermaid
flowchart LR
    A --> B
```
"""
        self.assertEqual(check_structure(source), [])
        for before, after, code in [
            ("### Setup", "#### Setup", "DOC_LEVEL"),
            ("### Setup", "##### Setup", "DOC_LEVEL"),
            ("**Table 1: Services**", "", "DOC_CAPTION"),
            ("**Figure 1: Services**", "", "DOC_CAPTION"),
            ("**Procedure 1: Start the service**", "", "DOC_CAPTION"),
        ]:
            with self.subTest(code=code, before=before):
                findings = check_structure(source.replace(before, after))
                self.assertTrue(any(code in finding for finding in findings))

    def test_wrong_title_count_and_suppression_are_rejected(self) -> None:
        self.assertIn("DOC_TITLE", check_structure("# Test\n\n# Test\n")[0])
        self.assertIn("DOC_TITLE", check_structure("Text.\n")[0])
        self.assertIn("DOC_SUPPRESSION", check_structure("# Test\n<!-- vale off -->\n")[0])

    def test_reader_links_repository_files_without_a_list(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / "docs/adr").mkdir(parents=True)
            (root / "docs/guide.md").write_text("# Guide\n")
            (root / "scripts").mkdir()
            (root / "scripts/ci.py").write_text("")
            config = MkDocsConfig()
            config.repo_url = "https://example.invalid/repository"
            page = Page("Test", File("adr/2026-12-29-test.md", "/docs", "/site", False), config)
            url = "https://example.invalid/repository/blob/revision/scripts/ci.py"
            with (
                patch.object(docs_hooks, "ROOT", root),
                patch.object(subprocess, "check_output", return_value="revision\n"),
            ):
                for link, expected in (
                    ("../../scripts/ci.py", url),
                    ("../../scripts/ci.py#lanes", url + "#lanes"),
                    ("../guide.md", "../guide.md"),
                    ("../../missing.py", "../../missing.py"),
                    ("../../../outside.py", "../../../outside.py"),
                ):
                    with self.subTest(link=link):
                        rendered = docs_hooks.on_page_markdown(
                            f"[Link]({link})", page=page, config=config
                        )
                        self.assertEqual(rendered, f"[Link]({expected})")

    def test_reader_discovers_design_records(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            designs = root / "architecture/designs"
            (designs / "0649").mkdir(parents=True)
            (root / "docs").mkdir()
            (designs / "0649-disk.md").write_text(
                "---\ndesign: 649\nissue: 649\ntitle: Admit disks\n---\n"
            )
            (designs / "0649/02-index.md").write_text(
                '---\ndesign: "0649.2"\nissue: 649\ntitle: Build the index\n---\n'
            )
            config = MkDocsConfig()
            config.repo_url = "https://example.invalid/repo"
            page = Page("Model", File("model.md", "/docs", "/site", False), config)
            base = "https://example.invalid/repo/blob/revision/architecture/designs"
            with (
                patch.object(docs_hooks, "ROOT", root),
                patch.object(subprocess, "check_output", return_value="revision\n"),
            ):
                rendered = docs_hooks.on_page_markdown(
                    "<!-- design-records -->", page=page, config=config
                )
                self.assertEqual(
                    set(rendered.splitlines()),
                    {
                        f"- [Design 0649: Admit disks]({base}/0649-disk.md)",
                        f"- [Design 0649.2: Build the index]({base}/0649/02-index.md)",
                    },
                )
                (designs / "0650-link.md").symlink_to(root / "outside.md")
                with self.assertRaisesRegex(PluginError, "regular files"):
                    docs_hooks.on_page_markdown("<!-- design-records -->", page=page, config=config)

    def test_reader_includes_the_verified_assets(self) -> None:
        config = MkDocsConfig()
        config.site_dir = "/site"
        config.use_directory_urls = False
        config.plugins = PluginCollection()
        config.plugins._current_plugin = None
        with patch.object(docs_hooks, "asset_path", side_effect=lambda tool, name: f"/mise/{name}"):
            rendered = docs_hooks.on_files(Files([]), config=config)
        mermaid = rendered.get_file_from_path("assets/mermaid.min.js")
        assert mermaid is not None
        self.assertEqual(mermaid.abs_src_path, "/mise/mermaid.min.js")

    def test_primary_designs_use_the_plain_issue_number(self) -> None:
        def record(design: int, issue: int, title: str, caption: str) -> str:
            front = f"---\ndesign: {design}\nissue: {issue}\ntitle: T\n---\n\n"
            return front + f"# {title}\n\n**Table {caption}: Values**\n"

        for issue in (466, 1000, 5000):
            with self.subTest(issue=issue):
                name = f"architecture/designs/{issue:04d}-test.md"
                source = record(issue, issue, f"Design {issue:04d}: T", f"{issue}.1")
                self.assertEqual(check_docs.check_design_record(name, source), [])
        old_name = "architecture/designs/4660-test.md"
        self.assertTrue(
            check_docs.check_design_record(old_name, record(4660, 466, "Design 0466: T", "4660.1"))
        )
        name = "architecture/designs/0466-test.md"
        errors = check_docs.check_design_record(name, record(466, 466, "Design 0467: T", "467.1"))
        self.assertEqual(
            [error.split(": ")[1] for error in errors],
            ["DESIGN_TITLE", "DESIGN_CAPTION"],
        )
        self.assertIn(
            "DESIGN_NUMBER", check_docs.check_design_record(name, "# Design 0466: T\n")[0]
        )

    def test_additional_design_documents_have_issue_local_ids(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            designs = root / "architecture/designs"
            documents = designs / "0466"
            documents.mkdir(parents=True)
            (designs / "0466-primary.md").write_text(
                "---\ndesign: 466\nissue: 466\ntitle: Primary\n---\n\n# Design 0466: Primary\n"
            )
            (designs / "0467-other.md").write_text(
                "---\ndesign: 467\nissue: 467\ntitle: Other\n---\n\n# Design 0467: Other\n"
            )
            source = (
                '---\ndesign: "0466.2"\nissue: 466\ntitle: Detail\n---\n\n'
                "# Design 0466.2: Detail\n\n**Figure 466.2.1: Flow**\n"
            )
            (documents / "02-detail.md").write_text(source)
            self.assertEqual(check_docs.check_design_records(root), [])
            wrong_issue = source.replace("issue: 466", "issue: 467")
            errors = check_docs.check_design_record(
                "architecture/designs/0466/02-detail.md", wrong_issue
            )
            self.assertIn("DESIGN_NUMBER", errors[0])
            (documents / "02-duplicate.md").write_text(source)
            errors = check_docs.check_design_records(root)
            self.assertTrue(any("duplicate design document" in error for error in errors))

    def test_reader_uses_standard_mermaid_fences_and_unicode_anchors(self) -> None:
        config = MkDocsConfig()
        config.load_dict({"site_name": "Test", "markdown_extensions": ["toc"]})
        config.validate()
        rendered = docs_hooks.on_config(config)
        self.assertIn("pymdownx.superfences", rendered.markdown_extensions)
        fences = rendered.mdx_configs["pymdownx.superfences"]["custom_fences"]
        self.assertEqual([fence["name"] for fence in fences], ["mermaid"])
        self.assertEqual(
            rendered.mdx_configs["toc"]["slugify"]("30.4 OpenRÆ Go", "-"), "304-openræ-go"
        )

    def test_asset_path_reads_the_mise_install_directory(self) -> None:
        with patch.object(
            subprocess, "check_output", return_value="/mise/installs/mermaid\n"
        ) as run:
            path = docs_hooks.asset_path("http:mermaid", "mermaid.min.js")
        self.assertEqual(path, "/mise/installs/mermaid/mermaid.min.js")
        self.assertEqual(run.call_args.args[0], ["mise", "where", "http:mermaid"])


class DocumentCommandTest(unittest.TestCase):
    def test_default_command_returns_failure_for_bad_structure(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docs").mkdir()
            (root / "docs/test.md").write_text("# Test\n\n### Wrong\n")
            (root / "mkdocs.yml").write_text("site_name: Test\n")
            with (
                patch.object(check_docs, "ROOT", root),
                patch.object(sys, "argv", ["check_docs.py"]),
                patch("sys.stdout", new_callable=io.StringIO) as output,
            ):
                self.assertEqual(check_docs.main(), 1)
                self.assertIn("DOC_LEVEL", output.getvalue())
                (root / "docs/test.md").write_text("# Test\n\n## Scope\n")
                self.assertEqual(check_docs.main(), 0)

    def test_repository_prose_preserves_path_rules_and_ignores_deleted_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "docs/notes/scratch").mkdir(parents=True)
            (root / "docs/notes/scratch/old.md").write_text("Historical notes.\n")
            (root / "docs/current.md").write_text("Read the current guide.\n")
            listed = (
                b"docs/current.md\0docs/notes/scratch/old.md\0docs/deleted.md\0docs/current.md\0"
            )
            with (
                patch.object(check_docs, "ROOT", root),
                patch.object(sys, "argv", ["check_docs.py", "--prose-all"]),
                patch.object(subprocess, "check_output", return_value=listed),
                patch.object(subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run,
            ):
                self.assertEqual(check_docs.main(), 0)
                self.assertEqual(
                    run.call_args.args[0],
                    [
                        "vale",
                        "--config",
                        str(root / ".vale.ini"),
                        "docs/current.md",
                        "docs/notes/scratch/old.md",
                    ],
                )

    def test_repository_prose_excludes_the_generated_changelog(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            for name in ("docs/guide.md", "CHANGELOG.md"):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text("Read the guide.\n")
            with patch.object(check_docs, "ROOT", root):
                self.assertEqual(check_docs.prose_paths(), [root / "docs/guide.md"])

    def test_explicit_prose_uses_trusted_style_and_returns_vale_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            path = root / "body.md"
            path.write_text("Utilize the service.\n")
            with (
                patch.object(check_docs, "ROOT", root),
                patch.object(sys, "argv", ["check_docs.py", "--prose", str(path)]),
                patch.object(subprocess, "run", return_value=SimpleNamespace(returncode=1)) as run,
            ):
                self.assertEqual(check_docs.main(), 1)
                self.assertEqual(
                    run.call_args.args[0], ["vale", "--config", str(root / ".vale.ini"), str(path)]
                )

    def test_unsafe_inputs_stop_before_vale(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, tempfile.TemporaryDirectory() as other:
            root = Path(temporary).resolve()
            outside = Path(other).resolve() / "outside.md"
            outside.write_text("Read the guide.\n")
            source = root / "source.md"
            source.write_text("<!-- vale off -->\nUtilize the service.\n")
            link = root / "linked.md"
            link.symlink_to(source)
            for path, code in (
                (source, "DOC_SUPPRESSION"),
                (link, "must be regular files"),
                (outside, "must be in the repository"),
                (root / ".." / outside.parent.name / outside.name, "must be in the repository"),
            ):
                with (
                    self.subTest(path=path),
                    patch.object(check_docs, "ROOT", root),
                    patch.object(sys, "argv", ["check_docs.py", "--prose", str(path)]),
                    patch.object(subprocess, "run") as run,
                    patch("sys.stdout", new_callable=io.StringIO) as output,
                ):
                    self.assertEqual(check_docs.main(), 1)
                    self.assertIn(code, output.getvalue())
                    run.assert_not_called()


@unittest.skipUnless(shutil.which("vale"), "Vale integration runs in make check with pinned tools")
class ValeStyleTest(unittest.TestCase):
    def lint(self, text: str) -> set[str]:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "sample.md"
            path.write_text(text)
            result = subprocess.run(
                ["vale", "--config", str(ROOT / ".vale.ini"), "--output=JSON", str(path)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertIn(result.returncode, (0, 1), result.stderr)
            return {a["Check"] for alerts in json.loads(result.stdout).values() for a in alerts}

    def test_each_style_rule_has_a_negative_case(self) -> None:
        cases = {
            "Contractions": "The service doesn't start.",
            "PlainWords": "Utilize the backup.",
            "Ambiguity": "Select the host and/or the disk.",
            "Modals": "The operator should start the service.",
            "Semicolons": "Start the service; check its status.",
            "SentenceLength": "The service " + "records " * 24 + "events.",
            "ProcedureLength": "1. Read " + "each " * 20 + "record.",
            "Terminology": "The control-plane stamp owns the operation.",
            "PassiveVoice": "The service is started by the operator.",
        }
        for rule, text in cases.items():
            with self.subTest(rule=rule):
                self.assertIn(f"Autarchy.{rule}", self.lint(text))
        self.assertIn("Vale.Repetition", self.lint("Start the the service."))

    def test_prose_scopes_and_literal_exclusions(self) -> None:
        clean = """# 1 Service

The operator starts PostgreSQL 16. The API records the result.

1. Reserve 64 GiB for the host.
2. Read the [service log](https://example.invalid/should/utilize).

| Service | State |
| --- | --- |
| PostgreSQL | Ready |

Use `should utilize` as the literal test input.

```text
should utilize; doesn't
```
"""
        self.assertEqual(self.lint(clean), set())
        for bad in (
            "# Utilize storage",
            "| Action |\n| --- |\n| Utilize storage |",
            "[Utilize storage](https://example.invalid)",
        ):
            with self.subTest(bad=bad):
                self.assertIn("Autarchy.PlainWords", self.lint(bad))

    def test_quoted_text_keeps_the_words_of_its_source(self) -> None:
        quoted = (
            'The standard says "the plan shall be kept up-to-date; it doesn\'t lapse".\n\n'
            "The guide says \u201cthe operator should utilize the backup\u201d."
        )
        self.assertEqual(self.lint(quoted), set())
        for bad, rule in (
            ("The plan shall be kept up-to-date.", "Modals"),
            ('The operator "starts" the service; it doesn\'t wait.', "Semicolons"),
        ):
            with self.subTest(bad=bad):
                self.assertIn(f"Autarchy.{rule}", self.lint(bad))

    def test_word_limits_and_dates(self) -> None:
        for limit, prefix, rule in ((25, "", "SentenceLength"), (20, "1. ", "ProcedureLength")):
            with self.subTest(limit=limit):
                self.assertNotIn(
                    f"Autarchy.{rule}",
                    self.lint(prefix + "Read " + "each " * (limit - 2) + "record."),
                )
                self.assertIn(
                    f"Autarchy.{rule}",
                    self.lint(prefix + "Read " + "each " * (limit - 1) + "record."),
                )
        self.assertEqual(self.lint("Review date: May 2026."), set())
        self.assertIn("Autarchy.Modals", self.lint("The host may restart."))

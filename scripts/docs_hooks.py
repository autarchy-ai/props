"""Configure the documentation reader with standard extensions and link repository files."""

import os
import re
import subprocess
from pathlib import Path

from markdown.extensions.toc import slugify_unicode
from mkdocs.config.defaults import MkDocsConfig
from mkdocs.exceptions import PluginError
from mkdocs.structure.files import File, Files
from mkdocs.structure.pages import Page
from mkdocs.utils.meta import get_data
from pymdownx.superfences import fence_div_format

ROOT = Path(__file__).resolve().parents[1]

# mise installs these pinned reader assets and verifies them against mise.lock.
ASSETS = (
    ("http:mermaid", "mermaid.min.js", "assets/mermaid.min.js"),
    ("http:mermaid-license", "mermaid.LICENSE", "assets/mermaid.LICENSE"),
)

DESIGN_RECORDS = "<!-- design-records -->"
REPOSITORY_LINK = re.compile(r"\]\((\.\./[^)\s#]+)(#[^)\s]*)?\)")


def asset_path(tool: str, name: str) -> str:
    """Return the path of a reader asset that mise installed."""
    directory = subprocess.check_output(["mise", "where", tool], cwd=ROOT, text=True).strip()
    return str(Path(directory) / name)


def design_records() -> list[Path]:
    """Find the design records, which must be regular files."""
    records = sorted(
        (ROOT / "architecture/designs").rglob("*.md"), key=lambda path: path.as_posix()
    )
    if any(path.is_symlink() for path in records):
        raise PluginError("Design records must be regular files.")
    return records


def on_config(config: MkDocsConfig) -> MkDocsConfig:
    """Render Mermaid fences and Unicode heading anchors with standard extensions."""
    config.markdown_extensions.append("pymdownx.superfences")
    config.mdx_configs["pymdownx.superfences"] = {
        "custom_fences": [{"name": "mermaid", "class": "mermaid", "format": fence_div_format}]
    }
    config.mdx_configs.setdefault("toc", {})["slugify"] = slugify_unicode
    return config


def on_files(files: Files, *, config: MkDocsConfig) -> Files:
    """Include the verified reader assets."""
    for tool, name, destination in ASSETS:
        files.append(File.generated(config, destination, abs_src_path=asset_path(tool, name)))
    return files


def list_design_records(parent: Path) -> str:
    """Render one link for each design record."""
    entries = []
    for path in design_records():
        _, metadata = get_data(path.read_text(encoding="utf-8"))
        number = metadata["design"]
        identifier = f"{number:04d}" if isinstance(number, int) else number
        target = os.path.relpath(path, parent)
        entries.append(f"- [Design {identifier}: {metadata['title']}]({target})")
    return "\n".join(entries)


def on_page_markdown(markdown: str, *, page: Page, config: MkDocsConfig, **kwargs: object) -> str:
    """Link files outside the documentation to the revision that the reader shows.

    MkDocs reports a link to a file that does not exist, and strict mode then fails the build.
    """
    docs = ROOT / "docs"
    parent = docs / Path(page.file.src_uri).parent
    if DESIGN_RECORDS in markdown:
        markdown = markdown.replace(DESIGN_RECORDS, list_design_records(parent))
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()

    def repository_link(match: re.Match[str]) -> str:
        target = (parent / match[1]).resolve()
        if target.is_relative_to(docs) or not target.is_relative_to(ROOT) or not target.is_file():
            return match[0]
        url = f"{config['repo_url']}/blob/{revision}/{target.relative_to(ROOT).as_posix()}"
        return f"]({url}{match[2] or ''})"

    return REPOSITORY_LINK.sub(repository_link, markdown)

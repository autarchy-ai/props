"""Check document titles, file names and captions, and run the trusted Vale style.

MkDocs strict mode checks links and anchors, so this script checks only
the rules that no standard tool covers.
"""

from __future__ import annotations

import argparse
import re
import subprocess
from pathlib import Path

import yaml
from markdown_it import MarkdownIt
from markdown_it.token import Token

ROOT = Path(__file__).resolve().parents[1]
PARSER = MarkdownIt("commonmark").enable("table")
DESIGN_CAPTION = re.compile(r"^\*\*(?:Table|Figure|Procedure) ([0-9.]+)\.\d+:", re.MULTILINE)
DESIGN_SLUG = r"[a-z0-9]+(?:-[a-z0-9]+)*"
DOCUMENT = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*\.md")
DECISION = re.compile(rf"\d{{4}}-\d{{2}}-\d{{2}}-{DESIGN_SLUG}\.md")
PRIMARY_DESIGN = re.compile(rf"([0-9]{{4}})-{DESIGN_SLUG}\.md")
DESIGN_DOCUMENT = re.compile(rf"([0-9]{{4}})/([0-9]{{2,}})-{DESIGN_SLUG}\.md")


def check_levels(headings: list[tuple[int, str, int]]) -> list[str]:
    """Check that heading levels are consecutive and stop at h4."""
    errors: list[str] = []
    previous = 1
    for level, _, line in headings:
        if level > 4 or level > previous + 1:
            errors.append(f"{line}: DOC_LEVEL: use consecutive heading levels through h4")
        previous = level
    return errors


def caption_kind(token: Token) -> str | None:
    """Identify blocks that require a numbered caption."""
    kinds = {"table_open": "Table", "ordered_list_open": "Procedure", "fence": "Figure"}
    if token.type == "ordered_list_open" and token.level != 0:
        return None
    if token.type == "fence" and token.info.strip() != "mermaid":
        return None
    return kinds.get(token.type)


def check_captions(tokens: list[Token], lines: list[str]) -> list[str]:
    """Check each table, figure and procedure caption."""
    counts = {"Table": 0, "Figure": 0, "Procedure": 0}
    errors: list[str] = []
    for token in tokens:
        kind = caption_kind(token)
        if kind:
            line = (token.map[0] + 1) if token.map else 1
            counts[kind] += 1
            prefix = f"**{kind} {counts[kind]}: "
            preceding = [s.strip() for s in lines[: line - 1] if s.strip()]
            if not preceding or not preceding[-1].startswith(prefix):
                errors.append(f"{line}: DOC_CAPTION: add '{prefix}...**' before the {kind.lower()}")
    return errors


def document_headings(tokens: list[Token]) -> list[tuple[int, str, int]]:
    """Read heading levels, text and source lines from parsed Markdown."""
    return [
        (int(token.tag[1]), tokens[index + 1].content, token.map[0] + 1 if token.map else 1)
        for index, token in enumerate(tokens)
        if token.type == "heading_open"
    ]


def check_structure(source: str) -> list[str]:
    """Check a document's visible structure without reading external inputs."""
    tokens = PARSER.parse(source)
    headings = document_headings(tokens)
    errors = check_levels(headings)
    if sum(level == 1 for level, _, _ in headings) != 1:
        errors.append("DOC_TITLE: use exactly one document title")
    errors.extend(check_captions(tokens, source.splitlines()))
    if re.search(r"<!--\s*vale\b", source, re.IGNORECASE):
        errors.append("DOC_SUPPRESSION: configure a named exception in the writing profile")
    return errors


def check_repository(root: Path) -> list[str]:
    """Check the file name and structure of every document, and refuse a list of documents.

    A shared list or number sequence makes parallel branches conflict.
    """
    errors: list[str] = []
    config = yaml.safe_load((root / "mkdocs.yml").read_text(encoding="utf-8"))
    if "nav" in config:
        errors.append("mkdocs.yml: DOC_NAV: remove nav, because MkDocs finds each document")
    docs = root / "docs"
    for path in sorted(docs.rglob("*.md")):
        relative = path.relative_to(docs)
        name = f"docs/{relative.as_posix()}"
        if relative.parts[0] == "adr":
            if not DECISION.fullmatch(path.name):
                errors.append(f"{name}: DOC_FILENAME: use 'YYYY-MM-DD-<name>.md'")
        elif not DOCUMENT.fullmatch(path.name):
            errors.append(f"{name}: DOC_FILENAME: use lowercase words without a number prefix")
        findings = check_structure(path.read_text(encoding="utf-8"))
        errors.extend(f"{name}:{finding}" for finding in findings)
    return errors


def check_design_record(name: str, source: str) -> list[str]:
    """Check primary and issue-local document identities, titles and captions."""
    relative = name.removeprefix("architecture/designs/")
    primary = PRIMARY_DESIGN.fullmatch(relative)
    additional = DESIGN_DOCUMENT.fullmatch(relative)
    if primary:
        identifier = primary[1]
        issue = int(identifier)
        design: int | str = issue
        caption = str(issue)
    elif additional:
        namespace, ordinal = additional.groups()
        issue, position = int(namespace), int(ordinal)
        if position < 2 or ordinal != f"{position:02d}":
            return [f"{name}: DESIGN_NUMBER: number additional documents from 02"]
        identifier = f"{namespace}.{position}"
        design = identifier
        caption = f"{issue}.{position}"
    else:
        return [f"{name}: DESIGN_NUMBER: use NNNN-slug.md or NNNN/02-slug.md"]

    block, separator, _ = source.removeprefix("---\n").partition("\n---\n")
    meta = yaml.safe_load(block) if source.startswith("---\n") and separator else None
    if (
        not isinstance(meta, dict)
        or type(meta.get("issue")) is not int
        or meta["issue"] != issue
        or issue == 0
        or type(meta.get("design")) is not type(design)
        or meta["design"] != design
        or not isinstance(meta.get("title"), str)
        or not meta["title"].strip()
    ):
        return [f"{name}: DESIGN_NUMBER: set the design ID, issue, and title in the front matter"]

    errors: list[str] = []
    heading = f"# Design {identifier}: "
    if not any(line.startswith(heading) for line in source.splitlines()):
        errors.append(f"{name}: DESIGN_TITLE: start the title with '{heading}'")
    if any(number != caption for number in DESIGN_CAPTION.findall(source)):
        errors.append(f"{name}: DESIGN_CAPTION: number each caption '{caption}.N'")
    return errors


def check_design_records(root: Path) -> list[str]:
    """Check every design record of the architecture model."""
    directory = root / "architecture/designs"
    primaries = {
        match[1]
        for path in directory.glob("*.md")
        if (match := PRIMARY_DESIGN.fullmatch(path.name))
    }
    documents: set[tuple[str, str]] = set()
    errors: list[str] = []
    for path in sorted(directory.rglob("*.md")):
        relative = path.relative_to(directory).as_posix()
        name = f"architecture/designs/{relative}"
        errors.extend(check_design_record(name, path.read_text(encoding="utf-8")))
        if match := DESIGN_DOCUMENT.fullmatch(relative):
            namespace, ordinal = match.groups()
            if namespace not in primaries:
                errors.append(
                    f"{name}: DESIGN_NUMBER: add a primary design for issue {int(namespace)}"
                )
            if (namespace, ordinal) in documents:
                errors.append(f"{name}: DESIGN_NUMBER: duplicate design document {ordinal}")
            documents.add((namespace, ordinal))
    return errors


def prose_paths() -> list[Path]:
    """List tracked and unignored Markdown files that still exist, except the generated changelog."""
    listed = (
        subprocess.check_output(
            [
                "git",
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
                "--",
                "*.md",
                ":(exclude)CHANGELOG.md",
            ],
            cwd=ROOT,
        )
        .decode()
        .split("\0")
    )
    return sorted({ROOT / name for name in listed if name and (ROOT / name).is_file()})


def prose_input_error(path: Path) -> str | None:
    """Reject inputs outside the repository, indirect inputs and embedded Vale overrides."""
    if path.is_symlink():
        return f"{path}: DOC_INPUT: prose inputs must be regular files"
    source = path.resolve()
    if not source.is_relative_to(ROOT):
        return f"{path}: DOC_INPUT: prose inputs must be in the repository"
    if re.search(r"<!--\s*vale\b", source.read_text(encoding="utf-8"), re.IGNORECASE):
        return f"{path}: DOC_SUPPRESSION: remove the Vale directive"
    return None


def check_prose(paths: list[Path], *, relative: bool) -> int:
    """Run Vale with the repository configuration after input checks."""
    for path in paths:
        error = prose_input_error(path)
        if error:
            print(error)
            return 1
    names = [str(path.relative_to(ROOT)) if relative else str(path.resolve()) for path in paths]
    command = ["vale", "--config", str(ROOT / ".vale.ini"), *names]
    return subprocess.run(command, cwd=ROOT, check=False).returncode


def main() -> int:
    """Run structure checks or check supplied prose with trusted Vale rules."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prose", nargs="+", type=Path)
    parser.add_argument("--prose-all", action="store_true")
    args = parser.parse_args()
    paths = prose_paths() if args.prose_all else args.prose
    if paths:
        return check_prose(paths, relative=args.prose_all)
    findings = check_repository(ROOT) + check_design_records(ROOT)
    for finding in findings:
        print(finding)
    if not findings:
        print("Document and design record names, titles and captions passed")
    return int(bool(findings))


if __name__ == "__main__":
    raise SystemExit(main())

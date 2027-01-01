# Repository instructions

This repository is one Go module, and a fork of [LogicNG for Go](https://github.com/booleworks/logicng-go).
Keep `LICENSE` and `NOTICES`, because they hold the licenses of the parent project and its sources.

## Documentation changes

To add a document, add one Markdown file to `docs/`. MkDocs finds it.
Do not add a list or an index of documents, and do not number documents or sections.
Name each file with lowercase words, for example `docs/repository-setup.md`.
Record each repository decision in its own file in `docs/adr/`.

## Checks and branches

Run only targeted checks locally, with explicit `FILES`, `TEST` or `PKG` values.
Use Makefile targets or `mise exec --` for direct tool commands, so child processes select the pinned versions in `mise.toml`.
The Go test data is in Git LFS. Install Git LFS before you run a test that reads `test/data/`.

Pull request CI selects its lanes from the changed paths.
The required `Validate` aggregate must pass before merge.

To add a lane, add it to `LANES` in `scripts/ci.py`.
Then add a job with the same name to `.github/workflows/ci.yml`, and add that job to `validate`.

Pull requests to `stage` and `main` run every lane.
To keep a slow lane off pull requests to `dev`, add it to `PROMOTION_ONLY` in `scripts/ci.py`.

Target pull requests at `dev`. There is no merge queue.
A pull request to `stage` must come from `dev`. A pull request to `main` must come from `stage`.
Release Please is the one exception, because it proposes the version change to `main`.

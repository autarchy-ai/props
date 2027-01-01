# Repository setup

This reference gives the facts that the configuration files do not show.
The [setup decision](adr/2027-01-01-repository-setup.md) records the choices for this repository.

## Sources

Read the configuration for the current lists. Do not copy a list of jobs, lanes or workflows into a document.

- `.github/branch-rules.json` declares the required checks and the merge rules of each branch.
- `scripts/ci.py` maps the changed paths to the test lanes.
- `.github/workflows/` holds the jobs.
- `release-please-config.json` holds the release rules.

## Branches

Changes move from a feature branch to `dev`, from `dev` to `stage`, and from `stage` to `main`.
Pull requests to `stage` and `main` run every lane, and so does the `ci:full` label.
GitHub blocks force pushes and deletion of these branches.
Repository administrators can bypass the required checks.

## Pull requests from forks

GitHub gives no Actions secrets to a pull request from a fork.
The SonarCloud job then fails, and `Validate` fails.
To accept the change, a maintainer puts its commits on a branch in this repository.

## Secrets

The organization holds `SONAR_TOKEN` and `GROUND_CONTROL_TOKEN` for GitHub Actions.
Dependabot cannot read those Actions secrets, so the repository has a Dependabot secret for `SONAR_TOKEN`.
